import mongoose, { Document, Model, Schema, Types } from 'mongoose';

export interface ISession extends Document {
  userId: Types.ObjectId;
  sessionId: string;
  refreshTokenHash: string;
  expiresAt: Date;
  isActive: boolean;
  userAgent?: string;
  ipAddress?: string;
  lastActivity: Date;
  createdAt?: Date;
  updatedAt?: Date;
}

const SessionSchema = new Schema<ISession>(
  {
    userId: { type: Schema.Types.ObjectId, ref: 'User', required: true, index: true },
    sessionId: { type: String, required: true },
    refreshTokenHash: { type: String, required: true },
    expiresAt: { type: Date, required: true },
    isActive: { type: Boolean, default: true, index: true },
    userAgent: { type: String },
    ipAddress: { type: String },
    lastActivity: { type: Date, default: Date.now, index: true },
  },
  {
    timestamps: true,
  }
);

// Ensure one session per (userId, sessionId)
SessionSchema.index({ userId: 1, sessionId: 1 }, { unique: true });

// TTL index: document will be removed when expiresAt is in the past.
// Do not also set `index: true` on the field: the plain index would be created first and block this one.
SessionSchema.index({ expiresAt: 1 }, { expireAfterSeconds: 0 });

const Session: Model<ISession> =
  mongoose.models.Session || mongoose.model<ISession>('Session', SessionSchema);

/**
 * Make sure expired sessions are removed by MongoDB.
 * Databases created by earlier versions have a plain index on `expiresAt`, which MongoDB
 * will not turn into a TTL index by itself, so replace it.
 */
export async function ensureSessionTtlIndex(): Promise<void> {
  const createTtlIndex = () => Session.collection.createIndex({ expiresAt: 1 }, { expireAfterSeconds: 0 });

  try {
    await createTtlIndex();
  } catch (error) {
    // 85: IndexOptionsConflict, 86: IndexKeySpecsConflict
    const code = (error as { code?: unknown }).code;
    if (code !== 85 && code !== 86) throw error;

    await Session.collection.dropIndex('expiresAt_1');
    await createTtlIndex();
  }
}

export default Session;
