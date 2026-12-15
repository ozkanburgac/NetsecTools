import React, { useEffect, useState, useCallback } from 'react';
import type { User } from 'firebase/auth';
import {
  CloudUpload,
  ExternalLink,
  RefreshCw,
  LogOut,
  CheckCircle2,
  AlertCircle,
  Loader2,
  Trash2,
  FileText,
  X,
} from 'lucide-react';
import {
  initGoogleDriveAuth,
  googleDriveSignIn,
  googleDriveLogout,
  listGuideCopiesInGoogleDrive,
  uploadPdfCopyToGoogleDrive,
  deleteGuideCopyFromGoogleDrive,
  GoogleDriveAuthError,
  type DriveGuideFile,
} from '../utils/googleDriveService';
import { useToast } from './Toast';

const DEFAULT_GUIDE_FILENAME = 'NetSec-Tool-Ubuntu-Installation-Guide.pdf';

type PendingConfirmAction =
  | {
      kind: 'create';
      fileName: string;
    }
  | {
      kind: 'overwrite';
      fileId: string;
      fileName: string;
    }
  | {
      kind: 'delete';
      fileId: string;
      fileName: string;
    };

function formatBytes(size?: string): string {
  const bytes = Number(size);
  if (!Number.isFinite(bytes) || bytes <= 0) return '';
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
}

function formatModifiedTime(iso?: string): string {
  if (!iso) return '';
  const date = new Date(iso);
  if (Number.isNaN(date.getTime())) return '';
  return date.toLocaleString();
}

export default function UbuntuGuideGoogleDrivePanel() {
  const { showToast } = useToast();

  const [isCheckingAuth, setIsCheckingAuth] = useState(true);
  const [needsAuth, setNeedsAuth] = useState(true);
  const [user, setUser] = useState<User | null>(null);
  const [token, setToken] = useState<string | null>(null);
  const [isLoggingIn, setIsLoggingIn] = useState(false);
  const [authNotice, setAuthNotice] = useState<string | null>(null);

  const [targetFileName, setTargetFileName] = useState(DEFAULT_GUIDE_FILENAME);
  const [driveFiles, setDriveFiles] = useState<DriveGuideFile[]>([]);
  const [loadingFiles, setLoadingFiles] = useState(false);
  const [filesError, setFilesError] = useState<string | null>(null);

  const [pendingAction, setPendingAction] = useState<PendingConfirmAction | null>(null);
  const [isMutating, setIsMutating] = useState(false);
  const [lastSavedFile, setLastSavedFile] = useState<DriveGuideFile | null>(null);

  const handleAuthExpired = useCallback((message?: string) => {
    setUser(null);
    setToken(null);
    setNeedsAuth(true);
    setDriveFiles([]);
    setLastSavedFile(null);
    setPendingAction(null);
    setAuthNotice(message || 'Your Google Drive session expired. Please sign in again.');
  }, []);

  const fetchDriveFiles = useCallback(
    async (accessToken: string) => {
      setLoadingFiles(true);
      setFilesError(null);
      try {
        const files = await listGuideCopiesInGoogleDrive(accessToken);
        setDriveFiles(files);
      } catch (err: any) {
        if (err instanceof GoogleDriveAuthError) {
          handleAuthExpired(err.message);
        } else {
          setFilesError(err?.message || 'Unable to load files from Google Drive.');
        }
      } finally {
        setLoadingFiles(false);
      }
    },
    [handleAuthExpired]
  );

  useEffect(() => {
    const unsubscribe = initGoogleDriveAuth(
      (signedInUser, accessToken) => {
        setUser(signedInUser);
        setToken(accessToken);
        setNeedsAuth(false);
        setIsCheckingAuth(false);
        setAuthNotice(null);
        void fetchDriveFiles(accessToken);
      },
      () => {
        setUser(null);
        setToken(null);
        setNeedsAuth(true);
        setIsCheckingAuth(false);
      }
    );
    return unsubscribe;
  }, [fetchDriveFiles]);

  const handleSignIn = async () => {
    setIsLoggingIn(true);
    setAuthNotice(null);
    try {
      const result = await googleDriveSignIn();
      setUser(result.user);
      setToken(result.accessToken);
      setNeedsAuth(false);
      showToast('Connected to Google Drive.', 'success');
      await fetchDriveFiles(result.accessToken);
    } catch (err: any) {
      const code = err?.code || '';
      if (code === 'auth/popup-closed-by-user' || code === 'auth/cancelled-popup-request') {
        setAuthNotice('Sign-in was cancelled. Click "Sign in with Google" to try again.');
      } else {
        setAuthNotice(
          err?.message || 'Sign-in was cancelled or blocked. Please allow pop-ups and try again.'
        );
      }
    } finally {
      setIsLoggingIn(false);
    }
  };

  const handleSignOut = async () => {
    try {
      await googleDriveLogout();
      setUser(null);
      setToken(null);
      setNeedsAuth(true);
      setDriveFiles([]);
      setLastSavedFile(null);
      setPendingAction(null);
      setAuthNotice(null);
      showToast('Disconnected from Google Drive.', 'info');
    } catch (err: any) {
      showToast(err?.message || 'Unable to sign out right now.', 'error');
    }
  };

  const executeConfirmedAction = async () => {
    if (!pendingAction || !token || isMutating) return;

    setIsMutating(true);
    setFilesError(null);
    try {
      if (pendingAction.kind === 'create' || pendingAction.kind === 'overwrite') {
        const pdfResp = await fetch('/api/docs/ubuntu-installation-guide.pdf');
        if (!pdfResp.ok) {
          throw new Error('Unable to load NetSec-Tool-Ubuntu-Installation-Guide.pdf from server.');
        }
        const pdfBlob = await pdfResp.blob();

        const saved = await uploadPdfCopyToGoogleDrive({
          pdfBlob,
          fileName: pendingAction.fileName,
          accessToken: token,
          existingFileId: pendingAction.kind === 'overwrite' ? pendingAction.fileId : undefined,
        });

        setLastSavedFile(saved);
        setPendingAction(null);
        showToast(
          pendingAction.kind === 'overwrite'
            ? `Updated "${saved.name}" in Google Drive.`
            : `Saved copy "${saved.name}" to Google Drive.`,
          'success'
        );
        await fetchDriveFiles(token);
      } else if (pendingAction.kind === 'delete') {
        await deleteGuideCopyFromGoogleDrive(pendingAction.fileId, token);
        if (lastSavedFile?.id === pendingAction.fileId) {
          setLastSavedFile(null);
        }
        const deletedName = pendingAction.fileName;
        setPendingAction(null);
        showToast(`Deleted "${deletedName}" from Google Drive.`, 'info');
        await fetchDriveFiles(token);
      }
    } catch (err: any) {
      if (err instanceof GoogleDriveAuthError) {
        handleAuthExpired(err.message);
      } else {
        const msg = err?.message || 'Google Drive operation failed.';
        setFilesError(msg);
        showToast(msg, 'error');
        setPendingAction(null);
      }
    } finally {
      setIsMutating(false);
    }
  };

  const normalizedFileName =
    targetFileName.trim().length > 0
      ? targetFileName.trim().endsWith('.pdf')
        ? targetFileName.trim()
        : `${targetFileName.trim()}.pdf`
      : DEFAULT_GUIDE_FILENAME;

  return (
    <div
      data-testid="ubuntu-guide-gdrive-panel"
      className="rounded-xl border border-zinc-200 dark:border-zinc-800 bg-zinc-50 dark:bg-zinc-950 p-4 space-y-4"
    >
      <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-3">
        <div>
          <h4 className="text-sm font-semibold text-zinc-900 dark:text-zinc-100 flex items-center gap-2">
            <CloudUpload size={16} className="text-emerald-600 dark:text-emerald-500" />
            Save Copy to Google Drive
          </h4>
          <p className="text-xs text-zinc-500 dark:text-zinc-400 mt-0.5">
            Upload <span className="font-mono">{DEFAULT_GUIDE_FILENAME}</span> directly to your Google Drive for backup or sharing.
          </p>
        </div>

        {!isCheckingAuth && !needsAuth && user && (
          <div className="flex flex-wrap items-center gap-2 shrink-0">
            <span
              data-testid="gdrive-connected-email"
              className="text-xs text-zinc-600 dark:text-zinc-300 font-medium px-2.5 py-1 rounded-lg bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800"
            >
              {user.email || user.displayName || 'Connected'}
            </span>
            <button
              type="button"
              onClick={() => token && void fetchDriveFiles(token)}
              disabled={loadingFiles}
              title="Refresh Google Drive copies"
              className="px-2.5 py-1.5 rounded-lg border border-zinc-200 dark:border-zinc-700 bg-white dark:bg-zinc-900 hover:bg-zinc-100 dark:hover:bg-zinc-800 text-xs font-medium text-zinc-700 dark:text-zinc-200 inline-flex items-center gap-1.5 transition-colors disabled:opacity-50"
            >
              <RefreshCw size={13} className={loadingFiles ? 'animate-spin' : ''} />
              Refresh
            </button>
            <button
              type="button"
              data-testid="gdrive-sign-out-btn"
              onClick={handleSignOut}
              className="px-2.5 py-1.5 rounded-lg border border-zinc-200 dark:border-zinc-700 bg-white dark:bg-zinc-900 hover:bg-zinc-100 dark:hover:bg-zinc-800 text-xs font-medium text-zinc-700 dark:text-zinc-200 inline-flex items-center gap-1.5 transition-colors"
            >
              <LogOut size={13} />
              Sign out
            </button>
          </div>
        )}
      </div>

      {isCheckingAuth ? (
        <div
          data-testid="gdrive-auth-loading"
          className="flex items-center gap-2 text-xs text-zinc-500 dark:text-zinc-400 py-2"
        >
          <Loader2 size={14} className="animate-spin text-emerald-500" />
          Checking Google Drive connection...
        </div>
      ) : needsAuth ? (
        <div
          data-testid="gdrive-signed-out-card"
          className="rounded-xl border border-zinc-200 dark:border-zinc-800 bg-white dark:bg-zinc-900 p-4 flex flex-col sm:flex-row sm:items-center justify-between gap-4"
        >
          <div className="space-y-1">
            <p className="text-sm font-medium text-zinc-900 dark:text-zinc-100">
              Connect Google Drive to copy this PDF guide
            </p>
            <p className="text-xs text-zinc-500 dark:text-zinc-400 max-w-xl">
              Signing in lets this app save and manage copies of{' '}
              <span className="font-mono">{DEFAULT_GUIDE_FILENAME}</span> in your Google Drive. Access is limited strictly to files created by this app.
            </p>
            {authNotice && (
              <p
                data-testid="gdrive-auth-notice"
                className="text-xs text-amber-600 dark:text-amber-400 flex items-center gap-1.5 pt-1"
              >
                <AlertCircle size={13} className="shrink-0" />
                {authNotice}
              </p>
            )}
          </div>

          {/* Official-style Sign in with Google button */}
          <button
            type="button"
            data-testid="gdrive-google-signin-btn"
            onClick={handleSignIn}
            disabled={isLoggingIn}
            className="shrink-0 inline-flex items-center justify-center gap-3 h-10 px-4 rounded-md bg-white hover:bg-zinc-50 active:bg-zinc-100 text-[#1f1f1f] border border-[#747775] shadow-xs text-sm font-medium tracking-[0.25px] transition-colors disabled:opacity-60 disabled:cursor-not-allowed cursor-pointer"
          >
            <span className="w-[18px] h-[18px] shrink-0 block">
              <svg
                version="1.1"
                xmlns="http://www.w3.org/2000/svg"
                viewBox="0 0 48 48"
                className="w-full h-full block"
                aria-hidden="true"
              >
                <path
                  fill="#EA4335"
                  d="M24 9.5c3.54 0 6.71 1.22 9.21 3.6l6.85-6.85C35.9 2.38 30.47 0 24 0 14.62 0 6.51 5.38 2.56 13.22l7.98 6.19C12.43 13.72 17.74 9.5 24 9.5z"
                />
                <path
                  fill="#4285F4"
                  d="M46.98 24.55c0-1.57-.15-3.09-.38-4.55H24v9.02h12.94c-.58 2.96-2.26 5.48-4.78 7.18l7.73 6c4.51-4.18 7.09-10.36 7.09-17.65z"
                />
                <path
                  fill="#FBBC05"
                  d="M10.53 28.59c-.48-1.45-.76-2.99-.76-4.59s.27-3.14.76-4.59l-7.98-6.19C.92 16.46 0 20.12 0 24c0 3.88.92 7.54 2.56 10.78l7.97-6.19z"
                />
                <path
                  fill="#34A853"
                  d="M24 48c6.48 0 11.93-2.13 15.89-5.81l-7.73-6c-2.15 1.45-4.92 2.3-8.16 2.3-6.26 0-11.57-4.22-13.47-9.91l-7.98 6.19C6.51 42.62 14.62 48 24 48z"
                />
                <path fill="none" d="M0 0h48v48H0z" />
              </svg>
            </span>
            <span>{isLoggingIn ? 'Signing in...' : 'Sign in with Google'}</span>
          </button>
        </div>
      ) : (
        <div data-testid="gdrive-authenticated-area" className="space-y-4">
          {/* Copy action form */}
          <div className="flex flex-col sm:flex-row sm:items-end gap-3">
            <div className="flex-1 min-w-0">
              <label
                htmlFor="gdrive-guide-filename"
                className="block text-xs font-medium text-zinc-700 dark:text-zinc-300 mb-1"
              >
                Google Drive File Name
              </label>
              <input
                id="gdrive-guide-filename"
                data-testid="gdrive-guide-filename-input"
                type="text"
                value={targetFileName}
                onChange={(e) => setTargetFileName(e.target.value)}
                placeholder={DEFAULT_GUIDE_FILENAME}
                className="w-full bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 rounded-xl px-3.5 py-2 text-xs font-mono text-zinc-900 dark:text-zinc-100 focus:outline-none focus:border-emerald-500"
              />
            </div>

            <button
              type="button"
              data-testid="copy-ubuntu-guide-gdrive-btn"
              onClick={() =>
                setPendingAction({
                  kind: 'create',
                  fileName: normalizedFileName,
                })
              }
              disabled={isMutating}
              className="px-4 py-2 rounded-xl bg-emerald-600 hover:bg-emerald-500 disabled:opacity-50 text-white text-xs font-semibold inline-flex items-center justify-center gap-1.5 transition-colors whitespace-nowrap shrink-0"
            >
              <CloudUpload size={14} />
              Copy to Google Drive
            </button>
          </div>

          {lastSavedFile && (
            <div
              role="status"
              data-testid="gdrive-upload-success-banner"
              className="rounded-xl p-3.5 border bg-emerald-500/10 border-emerald-500/30 text-emerald-700 dark:text-emerald-300 flex flex-col sm:flex-row sm:items-center justify-between gap-2 text-xs"
            >
              <div className="flex items-center gap-2 min-w-0">
                <CheckCircle2 size={16} className="shrink-0" />
                <span className="truncate">
                  Saved <strong>{lastSavedFile.name}</strong> to your Google Drive.
                </span>
              </div>
              {lastSavedFile.webViewLink && (
                <a
                  href={lastSavedFile.webViewLink}
                  target="_blank"
                  rel="noopener noreferrer"
                  className="inline-flex items-center gap-1 font-semibold underline underline-offset-2 shrink-0 hover:opacity-80"
                >
                  Open in Google Drive
                  <ExternalLink size={12} />
                </a>
              )}
            </div>
          )}

          {filesError && (
            <div
              role="alert"
              className="rounded-xl p-3.5 border bg-red-500/10 border-red-500/30 text-red-700 dark:text-red-300 flex flex-col sm:flex-row sm:items-center justify-between gap-2 text-xs"
            >
              <div className="flex items-center gap-2">
                <AlertCircle size={15} className="shrink-0" />
                <span>{filesError}</span>
              </div>
              <button
                type="button"
                onClick={() => token && void fetchDriveFiles(token)}
                className="px-2.5 py-1 rounded-lg bg-red-500/20 hover:bg-red-500/30 font-semibold shrink-0 transition-colors"
              >
                Retry
              </button>
            </div>
          )}

          {/* Live Drive copies list */}
          <div className="space-y-2">
            <div className="text-[11px] font-semibold uppercase tracking-wider text-zinc-500 dark:text-zinc-400">
              Saved Copies in Google Drive
            </div>

            {loadingFiles ? (
              <div className="space-y-2">
                <div className="h-11 rounded-lg bg-zinc-200/70 dark:bg-zinc-800/70 animate-pulse" />
                <div className="h-11 rounded-lg bg-zinc-200/50 dark:bg-zinc-800/50 animate-pulse" />
              </div>
            ) : driveFiles.length === 0 ? (
              <div className="rounded-lg border border-dashed border-zinc-300 dark:border-zinc-800 p-3 text-xs text-zinc-500 dark:text-zinc-400">
                No copies saved to Google Drive yet. Click <strong>Copy to Google Drive</strong> above to save a copy.
              </div>
            ) : (
              <div className="divide-y divide-zinc-200 dark:divide-zinc-800 rounded-xl border border-zinc-200 dark:border-zinc-800 bg-white dark:bg-zinc-900 overflow-hidden">
                {driveFiles.map((file) => (
                  <div
                    key={file.id}
                    className="px-3.5 py-2.5 flex flex-col sm:flex-row sm:items-center justify-between gap-2"
                  >
                    <div className="flex items-center gap-2.5 min-w-0">
                      <FileText size={15} className="text-emerald-500 shrink-0" />
                      <div className="min-w-0">
                        <div className="text-xs font-medium text-zinc-900 dark:text-zinc-100 truncate">
                          {file.name}
                        </div>
                        <div className="text-[11px] text-zinc-500 dark:text-zinc-400">
                          {[formatModifiedTime(file.modifiedTime), formatBytes(file.size)]
                            .filter(Boolean)
                            .join(' · ')}
                        </div>
                      </div>
                    </div>

                    <div className="flex items-center gap-2 shrink-0">
                      {file.webViewLink && (
                        <a
                          href={file.webViewLink}
                          target="_blank"
                          rel="noopener noreferrer"
                          className="px-2.5 py-1 rounded-lg border border-zinc-200 dark:border-zinc-700 hover:bg-zinc-100 dark:hover:bg-zinc-800 text-xs font-medium text-zinc-700 dark:text-zinc-200 inline-flex items-center gap-1 transition-colors"
                        >
                          Open
                          <ExternalLink size={12} />
                        </a>
                      )}
                      <button
                        type="button"
                        onClick={() =>
                          setPendingAction({
                            kind: 'overwrite',
                            fileId: file.id,
                            fileName: file.name,
                          })
                        }
                        disabled={isMutating}
                        className="px-2.5 py-1 rounded-lg border border-zinc-200 dark:border-zinc-700 hover:bg-zinc-100 dark:hover:bg-zinc-800 text-xs font-medium text-zinc-700 dark:text-zinc-200 transition-colors disabled:opacity-50"
                      >
                        Update Copy
                      </button>
                      <button
                        type="button"
                        onClick={() =>
                          setPendingAction({
                            kind: 'delete',
                            fileId: file.id,
                            fileName: file.name,
                          })
                        }
                        disabled={isMutating}
                        title={`Delete ${file.name} from Google Drive`}
                        className="p-1.5 rounded-lg border border-red-200 dark:border-red-900/50 text-red-600 dark:text-red-400 hover:bg-red-50 dark:hover:bg-red-950/50 transition-colors disabled:opacity-50"
                      >
                        <Trash2 size={13} />
                      </button>
                    </div>
                  </div>
                ))}
              </div>
            )}
          </div>
        </div>
      )}

      {/* Explicit confirmation dialog before writing/overwriting/deleting in Google Drive */}
      {pendingAction && (
        <div
          role="dialog"
          aria-modal="true"
          data-testid="gdrive-confirm-modal"
          className="fixed inset-0 z-50 flex items-center justify-center bg-black/60 backdrop-blur-xs p-4"
        >
          <div className="w-full max-w-md rounded-2xl bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 shadow-2xl p-6 space-y-4">
            <div className="flex items-start justify-between gap-3">
              <h4 className="text-base font-semibold text-zinc-900 dark:text-zinc-100">
                {pendingAction.kind === 'create' && 'Save copy to Google Drive?'}
                {pendingAction.kind === 'overwrite' && 'Overwrite existing Google Drive file?'}
                {pendingAction.kind === 'delete' && 'Delete file from Google Drive?'}
              </h4>
              <button
                type="button"
                onClick={() => !isMutating && setPendingAction(null)}
                disabled={isMutating}
                aria-label="Close confirmation dialog"
                className="text-zinc-400 hover:text-zinc-600 dark:hover:text-zinc-200"
              >
                <X size={18} />
              </button>
            </div>

            <p className="text-sm text-zinc-600 dark:text-zinc-300">
              {pendingAction.kind === 'create' && (
                <>
                  This will upload a new copy of{' '}
                  <strong className="font-mono text-zinc-900 dark:text-zinc-100">
                    {pendingAction.fileName}
                  </strong>{' '}
                  to your Google Drive ({user?.email || 'connected account'}).
                </>
              )}
              {pendingAction.kind === 'overwrite' && (
                <>
                  This will replace the contents of{' '}
                  <strong className="font-mono text-zinc-900 dark:text-zinc-100">
                    {pendingAction.fileName}
                  </strong>{' '}
                  in your Google Drive with the latest installation guide PDF.
                </>
              )}
              {pendingAction.kind === 'delete' && (
                <>
                  Are you sure you want to permanently delete{' '}
                  <strong className="font-mono text-zinc-900 dark:text-zinc-100">
                    {pendingAction.fileName}
                  </strong>{' '}
                  from your Google Drive? This action cannot be undone.
                </>
              )}
            </p>

            <div className="flex items-center justify-end gap-2.5 pt-2">
              <button
                type="button"
                onClick={() => setPendingAction(null)}
                disabled={isMutating}
                className="px-4 py-2 rounded-xl border border-zinc-200 dark:border-zinc-700 bg-zinc-50 dark:bg-zinc-800 hover:bg-zinc-100 dark:hover:bg-zinc-700 text-xs font-semibold text-zinc-700 dark:text-zinc-200 transition-colors disabled:opacity-50"
              >
                Cancel
              </button>
              <button
                type="button"
                data-testid="gdrive-confirm-proceed-btn"
                onClick={executeConfirmedAction}
                disabled={isMutating}
                className={`px-4 py-2 rounded-xl text-xs font-semibold text-white inline-flex items-center gap-1.5 transition-colors disabled:opacity-50 ${
                  pendingAction.kind === 'delete'
                    ? 'bg-red-600 hover:bg-red-500'
                    : 'bg-emerald-600 hover:bg-emerald-500'
                }`}
              >
                {isMutating && <Loader2 size={13} className="animate-spin" />}
                {pendingAction.kind === 'create' && (isMutating ? 'Saving...' : 'Confirm & Save Copy')}
                {pendingAction.kind === 'overwrite' &&
                  (isMutating ? 'Updating...' : 'Confirm & Overwrite')}
                {pendingAction.kind === 'delete' && (isMutating ? 'Deleting...' : 'Confirm Delete')}
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
