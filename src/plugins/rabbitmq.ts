import fp from 'fastify-plugin';
import amqp, { type Channel, type ChannelModel } from 'amqplib';
import type { FastifyInstance, FastifyPluginAsync } from 'fastify';

export interface RabbitMqOptions { url: string }

declare module 'fastify' {
  interface FastifyInstance {
    publishToQueue(queue: string, payload: Record<string, unknown>): Promise<void>;
    consumeQuorumQueue(queue: string, handler: (payload: Record<string, unknown>) => Promise<void>): Promise<void>;
  }
}

const rabbitMqPlugin: FastifyPluginAsync<RabbitMqOptions> = async (app, options) => {
  const connection: ChannelModel = await amqp.connect(options.url);
  const channel: Channel = await connection.createChannel();
  await channel.assertExchange('entitylocker.dlx', 'direct', { durable: true });
  await channel.assertExchange('entitylocker.retry', 'direct', { durable: true });
  await channel.assertQueue('q.status.cascade.retry', {
    durable: true,
    arguments: {
      'x-queue-type': 'quorum',
      'x-message-ttl': 5000,
      'x-dead-letter-exchange': '',
      'x-dead-letter-routing-key': 'q.status.cascade',
    },
  });
  await channel.bindQueue('q.status.cascade.retry', 'entitylocker.retry', 'q.status.cascade');
  await channel.assertQueue('q.status.cascade.dlq', { durable: true, arguments: { 'x-queue-type': 'quorum' } });
  await channel.bindQueue('q.status.cascade.dlq', 'entitylocker.dlx', 'q.status.cascade');
  await channel.assertQueue('q.status.cascade', {
    durable: true,
    arguments: {
      'x-queue-type': 'quorum',
      'x-dead-letter-exchange': 'entitylocker.dlx',
      'x-dead-letter-routing-key': 'q.status.cascade',
    },
  });

  app.decorate('publishToQueue', async (queue: string, payload: Record<string, unknown>) => {
    const published = channel.sendToQueue(queue, Buffer.from(JSON.stringify(payload)), { persistent: true, contentType: 'application/json' });
    if (!published) await new Promise<void>((resolve) => channel.once('drain', resolve));
  });

  app.decorate('consumeQuorumQueue', async (queue: string, handler: (payload: Record<string, unknown>) => Promise<void>) => {
    await channel.consume(queue, async (message) => {
      if (!message) return;
      try {
        const payload = JSON.parse(message.content.toString('utf8')) as Record<string, unknown>;
        await handler(payload);
        channel.ack(message);
      } catch {
        const attempt = Number(message.properties.headers?.attempt ?? 0);
        if (attempt < 3) {
          channel.publish('entitylocker.retry', 'q.status.cascade', message.content, { persistent: true, headers: { attempt: attempt + 1 } });
          channel.ack(message);
        } else {
          channel.publish('entitylocker.dlx', 'q.status.cascade', message.content, { persistent: true, headers: { attempt: 4, poison: true } });
          channel.ack(message);
        }
      }
    }, { noAck: false });
  });

  app.addHook('onClose', async () => {
    await channel.close();
    await connection.close();
  });
};

export default fp(rabbitMqPlugin, { name: 'rabbitmq-plugin' });
