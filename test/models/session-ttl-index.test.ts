import { jest } from '@jest/globals';
import Session, { ensureSessionTtlIndex } from '../../src/models/session.js';

describe('session TTL index', () => {
  afterEach(() => {
    jest.restoreAllMocks();
  });

  it('is the only index declared on expiresAt', () => {
    const indexes = Session.schema.indexes().filter(([fields]) => 'expiresAt' in fields);

    expect(indexes).toHaveLength(1);
    expect(indexes[0]?.[1]).toMatchObject({ expireAfterSeconds: 0 });
  });

  it('replaces the plain index left by earlier versions', async () => {
    const createIndex = jest
      .spyOn(Session.collection, 'createIndex')
      .mockRejectedValueOnce(Object.assign(new Error('conflict'), { code: 85 }))
      .mockResolvedValueOnce('expiresAt_1');
    const dropIndex = jest.spyOn(Session.collection, 'dropIndex').mockResolvedValue({} as any);

    await ensureSessionTtlIndex();

    expect(dropIndex).toHaveBeenCalledWith('expiresAt_1');
    expect(createIndex).toHaveBeenCalledTimes(2);
  });

  it('does not drop the index on other errors', async () => {
    jest.spyOn(Session.collection, 'createIndex').mockRejectedValueOnce(new Error('not authorized'));
    const dropIndex = jest.spyOn(Session.collection, 'dropIndex').mockResolvedValue({} as any);

    await expect(ensureSessionTtlIndex()).rejects.toThrow('not authorized');
    expect(dropIndex).not.toHaveBeenCalled();
  });
});
