import { useEffect, useState } from 'react';
import { useNavigate } from 'react-router-dom';
import { Button } from '@/components/ui/button';
import { Label } from '@/components/ui/label';
import { useToast } from '@/hooks/use-toast';
import { me, updateMe } from '@/api/auth';
import {
  requestExport,
  requestDeletion,
  confirmDeletion,
  downloadExport,
  type ExportInfo,
  type DeletionRequest,
} from '@/api/privacy';
import { setCurrency, clearToken, clearRefreshToken } from '@/lib/auth';

const SUPPORTED_CURRENCIES = [
  { code: 'INR', label: 'Indian Rupee (INR)' },
  { code: 'USD', label: 'US Dollar (USD)' },
  { code: 'EUR', label: 'Euro (EUR)' },
  { code: 'GBP', label: 'British Pound (GBP)' },
  { code: 'AED', label: 'UAE Dirham (AED)' },
  { code: 'SGD', label: 'Singapore Dollar (SGD)' },
  { code: 'AUD', label: 'Australian Dollar (AUD)' },
  { code: 'CAD', label: 'Canadian Dollar (CAD)' },
  { code: 'JPY', label: 'Japanese Yen (JPY)' },
];

export default function Account() {
  const { toast } = useToast();
  const navigate = useNavigate();
  const [email, setEmail] = useState('');
  const [currency, setCurrencyState] = useState('INR');
  const [loading, setLoading] = useState(true);
  const [saving, setSaving] = useState(false);
  const [exporting, setExporting] = useState(false);
  const [lastExport, setLastExport] = useState<ExportInfo | null>(null);
  const [deletePanelOpen, setDeletePanelOpen] = useState(false);
  const [deletionRequest, setDeletionRequest] = useState<DeletionRequest | null>(null);
  const [deletionPassword, setDeletionPassword] = useState('');
  const [confirmingDeletion, setConfirmingDeletion] = useState(false);

  useEffect(() => {
    const load = async () => {
      setLoading(true);
      try {
        const data = await me();
        setEmail(data.email);
        setCurrencyState(data.preferred_currency || 'INR');
      } catch (error: unknown) {
        const message =
          error instanceof Error ? error.message : 'Failed to load account';
        toast({ title: 'Failed to load account', description: message });
      } finally {
        setLoading(false);
      }
    };
    void load();
  }, [toast]);

  const onSave = async () => {
    setSaving(true);
    try {
      const updated = await updateMe({ preferred_currency: currency });
      setCurrency(updated.preferred_currency);
      toast({
        title: 'Account updated',
        description: `Default currency set to ${updated.preferred_currency}.`,
      });
    } catch (error: unknown) {
      const message =
        error instanceof Error ? error.message : 'Failed to update account';
      toast({ title: 'Failed to update account', description: message });
    } finally {
      setSaving(false);
    }
  };

  const onExport = async () => {
    setExporting(true);
    try {
      const info = await requestExport();
      setLastExport(info);
      toast({
        title: 'Export ready',
        description: 'Your data package has been generated and downloaded.',
      });
      try {
        await downloadExport(info.id);
      } catch (downloadError: unknown) {
        const message =
          downloadError instanceof Error
            ? downloadError.message
            : 'Download failed';
        toast({
          title: 'Export created, but the download failed',
          description: message,
        });
      }
    } catch (error: unknown) {
      const message =
        error instanceof Error ? error.message : 'Failed to create export';
      toast({ title: 'Failed to create export', description: message });
    } finally {
      setExporting(false);
    }
  };

  const onRequestDeletion = async () => {
    try {
      const req = await requestDeletion();
      setDeletionRequest(req);
      toast({
        title: 'Deletion request created',
        description: 'Enter your password to confirm. This step expires at ' +
          new Date(req.expires_at).toLocaleString() + '.',
      });
    } catch (error: unknown) {
      const message =
        error instanceof Error ? error.message : 'Failed to request deletion';
      toast({ title: 'Failed to request deletion', description: message });
    }
  };

  const onConfirmDeletion = async () => {
    if (!deletionRequest) return;
    setConfirmingDeletion(true);
    try {
      const result = await confirmDeletion(
        deletionRequest.request_id,
        deletionRequest.confirmation_token,
        deletionPassword,
      );
      clearToken();
      clearRefreshToken();
      toast({
        title: 'Account deletion confirmed',
        description: result.message,
      });
      navigate('/signin');
    } catch (error: unknown) {
      const message =
        error instanceof Error ? error.message : 'Deletion confirmation failed';
      toast({ title: 'Deletion confirmation failed', description: message });
      setConfirmingDeletion(false);
    }
  };

  return (
    <div className="page-wrap space-y-6">
      <div className="page-header">
        <div className="relative">
          <h1 className="page-title">Account Settings</h1>
          <p className="page-subtitle">
            Manage your profile defaults. Currency stays fixed until you change
            it again.
          </p>
        </div>
      </div>

      <div className="card card-interactive space-y-5 fade-in-up">
        {loading ? (
          <div className="text-sm text-muted-foreground">Loading account...</div>
        ) : (
          <>
            <div className="space-y-2">
              <Label>Email</Label>
              <div className="input bg-muted/30">{email}</div>
            </div>
            <div className="space-y-2">
              <Label htmlFor="preferred_currency">Preferred Currency</Label>
              <select
                id="preferred_currency"
                className="input"
                value={currency}
                onChange={(e) => setCurrencyState(e.target.value)}
              >
                {SUPPORTED_CURRENCIES.map((item) => (
                  <option key={item.code} value={item.code}>
                    {item.label}
                  </option>
                ))}
              </select>
            </div>
            <div className="flex justify-end">
              <Button
                variant="financial"
                onClick={onSave}
                disabled={saving || loading}
              >
                {saving ? 'Saving...' : 'Save Preferences'}
              </Button>
            </div>
          </>
        )}
      </div>

      <div className="card card-interactive space-y-5 fade-in-up">
        <div className="space-y-1">
          <Label>Data Privacy (GDPR)</Label>
          <p className="text-sm text-muted-foreground">
            Export a copy of all data we hold about you, or request permanent
            deletion of your account and records.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-3">
          <Button variant="financial" onClick={onExport} disabled={exporting}>
            {exporting ? 'Preparing export...' : 'Export My Data'}
          </Button>
          {lastExport && (
            <Button
              variant="ghost"
              onClick={() =>
                downloadExport(lastExport.id).catch((error: unknown) => {
                  const message =
                    error instanceof Error ? error.message : 'Download failed';
                  toast({ title: 'Download failed', description: message });
                })
              }
            >
              Download again
            </Button>
          )}
          <Button
            variant="destructive"
            onClick={() => setDeletePanelOpen(true)}
          >
            Delete Account
          </Button>
        </div>

        {lastExport && (
          <div className="text-sm text-muted-foreground">
            Last export created {new Date(lastExport.created_at).toLocaleString()},
            expires {new Date(lastExport.expires_at).toLocaleString()}.
            Checksum: {lastExport.checksum_sha256.slice(0, 16)}...
          </div>
        )}

        {deletePanelOpen && (
          <div className="space-y-3 rounded-md border p-4">
            <div className="space-y-2">
              {!deletionRequest ? (
                <>
                  <p className="text-sm text-muted-foreground">
                    Step 1 of 2: create a deletion request. You will be asked
                    for your password to confirm, after which your data is
                    deactivated immediately and purged permanently after a 30
                    day grace period.
                  </p>
                  <Button
                    variant="destructive"
                    onClick={onRequestDeletion}
                  >
                    Create Deletion Request
                  </Button>
                </>
              ) : (
                <>
                  <p className="text-sm text-muted-foreground">
                    Step 2 of 2: enter your password to confirm. This request
                    expires {new Date(deletionRequest.expires_at).toLocaleString()}.
                  </p>
                  <div className="space-y-2">
                    <Label htmlFor="deletion_password">Password</Label>
                    <input
                      id="deletion_password"
                      type="password"
                      className="input"
                      value={deletionPassword}
                      onChange={(e) => setDeletionPassword(e.target.value)}
                    />
                  </div>
                  <div className="flex gap-2">
                    <Button
                      variant="destructive"
                      onClick={onConfirmDeletion}
                      disabled={confirmingDeletion || !deletionPassword}
                    >
                      {confirmingDeletion
                        ? 'Deleting...'
                        : 'Permanently Delete My Account'}
                    </Button>
                    <Button
                      variant="ghost"
                      onClick={() => {
                        setDeletePanelOpen(false);
                        setDeletionRequest(null);
                        setDeletionPassword('');
                      }}
                    >
                      Cancel
                    </Button>
                  </div>
                </>
              )}
            </div>
          </div>
        )}
      </div>
    </div>
  );
}
