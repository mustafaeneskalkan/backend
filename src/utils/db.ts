import mongoose from 'mongoose';
import { ensureSessionTtlIndex } from '../models/session.js';
import logger from './logger.js';

const connectDB = async (mongoUri?: string) => {
  const uri = mongoUri || process.env.MONGODB_URI;
  if (!uri) {
    throw new Error('MONGODB_URI is not set in environment');
  }

  // Use the new URL parser and unified topology by default in mongoose 7+
  await mongoose.connect(uri);
  console.log('Connected to MongoDB');

  // The hourly cleanup job still removes expired sessions, so a failure here must not stop startup
  try {
    await ensureSessionTtlIndex();
  } catch (error) {
    logger.warn('Could not create the session TTL index', {
      error: error instanceof Error ? error.message : String(error)
    });
  }
};

export default connectDB;
