import { MongoMemoryServer } from 'mongodb-memory-server-core';
import mongoose from 'mongoose';

// The first run on a machine downloads a MongoDB binary, which can take a while.
const START_TIMEOUT_MS = 180_000;

/**
 * Runs the calling test file against its own temporary MongoDB, emptied after each test.
 * To use an installed MongoDB instead of a download, set MONGOMS_SYSTEM_BINARY
 * to the path of `mongod`.
 */
export function useTestDatabase(): void {
  let server: MongoMemoryServer | undefined;

  beforeAll(async () => {
    server = await MongoMemoryServer.create();
    await mongoose.connect(server.getUri());
  }, START_TIMEOUT_MS);

  afterEach(async () => {
    await Promise.all(Object.values(mongoose.models).map((model) => model.deleteMany({})));
  });

  afterAll(async () => {
    await mongoose.disconnect();
    await server?.stop();
  });
}
