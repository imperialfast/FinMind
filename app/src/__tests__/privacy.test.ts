import * as privacy from '@/api/privacy';

const EXPORT_BODY = {
  id: 7,
  status: 'ready',
  created_at: '2026-01-01T00:00:00Z',
  expires_at: '2026-01-02T00:00:00Z',
  downloaded_at: null,
  checksum_sha256: 'abc123',
  download_url: '/privacy/export/7',
};

describe('privacy api', () => {
  const originalFetch = global.fetch as any;

  beforeEach(() => {
    jest.resetAllMocks();
    localStorage.clear();
  });

  afterEach(() => {
    global.fetch = originalFetch;
  });

  it('requestExport posts to /privacy/export with bearer auth', async () => {
    localStorage.setItem('fm_token', 'tok123');
    global.fetch = jest
      .fn()
      .mockResolvedValueOnce(
        new Response(JSON.stringify(EXPORT_BODY), {
          status: 201,
          headers: { 'Content-Type': 'application/json' },
        }),
      );

    const res = await privacy.requestExport();
    expect(res.id).toBe(7);
    const call = (global.fetch as jest.Mock).mock.calls[0];
    expect(call[0]).toContain('/privacy/export');
    expect(call[1].method).toBe('POST');
    expect(call[1].headers.Authorization).toBe('Bearer tok123');
  });

  it('requestDeletion posts to /privacy/delete', async () => {
    localStorage.setItem('fm_token', 'tok123');
    global.fetch = jest
      .fn()
      .mockResolvedValueOnce(
        new Response(
          JSON.stringify({
            request_id: 3,
            confirmation_token: 'one-time',
            expires_at: '2026-01-02T00:00:00Z',
            message: 'ok',
          }),
          { status: 201, headers: { 'Content-Type': 'application/json' } },
        ),
      );

    const res = await privacy.requestDeletion();
    expect(res.request_id).toBe(3);
    const call = (global.fetch as jest.Mock).mock.calls[0];
    expect(call[0]).toContain('/privacy/delete');
    expect(call[1].method).toBe('POST');
  });

  it('confirmDeletion sends request id, token and password', async () => {
    localStorage.setItem('fm_token', 'tok123');
    global.fetch = jest
      .fn()
      .mockResolvedValueOnce(
        new Response(
          JSON.stringify({
            status: 'confirmed',
            purge_at: '2026-02-01T00:00:00Z',
            message: 'confirmed',
          }),
          { status: 200, headers: { 'Content-Type': 'application/json' } },
        ),
      );

    const res = await privacy.confirmDeletion(3, 'one-time', 'pw');
    expect(res.status).toBe('confirmed');
    const call = (global.fetch as jest.Mock).mock.calls[0];
    expect(call[0]).toContain('/privacy/delete/confirm');
    expect(call[1].method).toBe('POST');
    expect(JSON.parse(call[1].body)).toEqual({
      request_id: 3,
      confirmation_token: 'one-time',
      password: 'pw',
    });
  });

  it('getDeletionStatus maps the none state', async () => {
    localStorage.setItem('fm_token', 'tok123');
    global.fetch = jest
      .fn()
      .mockResolvedValueOnce(
        new Response(JSON.stringify({ status: 'none' }), {
          status: 200,
          headers: { 'Content-Type': 'application/json' },
        }),
      );

    const res = await privacy.getDeletionStatus();
    expect(res.status).toBe('none');
    const call = (global.fetch as jest.Mock).mock.calls[0];
    expect(call[0]).toContain('/privacy/delete/status');
    expect(call[1].method).toBe('GET');
  });

  it('downloadExport triggers a browser download with the served filename', async () => {
    localStorage.setItem('fm_token', 'tok123');
    const createObjectURL = jest.fn().mockReturnValue('blob:mock');
    const revokeObjectURL = jest.fn();
    const originalCreate = URL.createObjectURL;
    const originalRevoke = URL.revokeObjectURL;
    URL.createObjectURL = createObjectURL as any;
    URL.revokeObjectURL = revokeObjectURL as any;
    const clickSpy = jest
      .spyOn(HTMLAnchorElement.prototype, 'click')
      .mockImplementation(() => {});

    global.fetch = jest
      .fn()
      .mockResolvedValueOnce(
        new Response(new Blob([JSON.stringify(EXPORT_BODY)]), {
          status: 200,
          headers: {
            'Content-Type': 'application/json',
            'Content-Disposition': 'attachment; filename="finmind_export_7.json"',
          },
        }),
      );

    try {
      const name = await privacy.downloadExport(7);
      expect(name).toBe('finmind_export_7.json');
      const call = (global.fetch as jest.Mock).mock.calls[0];
      expect(call[0]).toContain('/privacy/export/7');
      expect(call[1].headers.Authorization).toBe('Bearer tok123');
      expect(createObjectURL).toHaveBeenCalledTimes(1);
      expect(revokeObjectURL).toHaveBeenCalledWith('blob:mock');
      expect(clickSpy).toHaveBeenCalledTimes(1);
    } finally {
      clickSpy.mockRestore();
      URL.createObjectURL = originalCreate;
      URL.revokeObjectURL = originalRevoke;
    }
  });

  it('downloadExport surfaces the parsed server error for a missing export', async () => {
    localStorage.setItem('fm_token', 'tok123');
    global.fetch = jest
      .fn()
      .mockResolvedValueOnce(
        new Response(JSON.stringify({ error: 'not found' }), {
          status: 404,
          headers: { 'Content-Type': 'application/json' },
        }),
      );

    await expect(privacy.downloadExport(99)).rejects.toThrow('not found');
  });
});
