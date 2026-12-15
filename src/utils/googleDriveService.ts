import { initializeApp, getApps, getApp } from 'firebase/app';
import {
  getAuth,
  signInWithPopup,
  GoogleAuthProvider,
  onAuthStateChanged,
  type User,
} from 'firebase/auth';
import firebaseConfig from '../../firebase-applet-config.json';

export const GOOGLE_DRIVE_SCOPES = [
  'https://www.googleapis.com/auth/drive.file',
];

const app = getApps().length > 0 ? getApp() : initializeApp(firebaseConfig);
const auth = getAuth(app);

const provider = new GoogleAuthProvider();
for (const scope of GOOGLE_DRIVE_SCOPES) {
  provider.addScope(scope);
}

// Track active popup sign-in so onAuthStateChanged does not clear state mid-flow.
let isSigningIn = false;
// Strictly in-memory OAuth access token cache (never persisted to localStorage/sessionStorage).
let cachedAccessToken: string | null = null;

export class GoogleDriveAuthError extends Error {
  constructor(message = 'Your Google Drive session has expired. Please sign in again.') {
    super(message);
    this.name = 'GoogleDriveAuthError';
  }
}

export interface DriveGuideFile {
  id: string;
  name: string;
  webViewLink?: string;
  modifiedTime?: string;
  size?: string;
}

export const initGoogleDriveAuth = (
  onAuthSuccess?: (user: User, token: string) => void,
  onAuthFailure?: () => void
) => {
  return onAuthStateChanged(auth, (user: User | null) => {
    if (user) {
      if (cachedAccessToken) {
        onAuthSuccess?.(user, cachedAccessToken);
      } else if (!isSigningIn) {
        cachedAccessToken = null;
        onAuthFailure?.();
      }
    } else {
      cachedAccessToken = null;
      onAuthFailure?.();
    }
  });
};

export const googleDriveSignIn = async (): Promise<{
  user: User;
  accessToken: string;
}> => {
  try {
    isSigningIn = true;
    const result = await signInWithPopup(auth, provider);
    const credential = GoogleAuthProvider.credentialFromResult(result);
    if (!credential?.accessToken) {
      throw new Error('Could not obtain a Google Drive access token. Please try signing in again.');
    }
    cachedAccessToken = credential.accessToken;
    return { user: result.user, accessToken: cachedAccessToken };
  } finally {
    isSigningIn = false;
  }
};

export const getGoogleDriveAccessToken = (): string | null => {
  return cachedAccessToken;
};

export const clearGoogleDriveAccessToken = (): void => {
  cachedAccessToken = null;
};

export const googleDriveLogout = async (): Promise<void> => {
  cachedAccessToken = null;
  await auth.signOut();
};

const isSafeHttpsUrl = (url: unknown): url is string => {
  if (typeof url !== 'string') return false;
  try {
    const parsed = new URL(url);
    return parsed.protocol === 'https:';
  } catch {
    return false;
  }
};

const sanitizeDriveFile = (raw: any): DriveGuideFile => ({
  id: String(raw?.id ?? ''),
  name: String(raw?.name ?? 'NetSec-Tool-Ubuntu-Installation-Guide.pdf'),
  webViewLink: isSafeHttpsUrl(raw?.webViewLink) ? raw.webViewLink : undefined,
  modifiedTime: typeof raw?.modifiedTime === 'string' ? raw.modifiedTime : undefined,
  size: typeof raw?.size === 'string' ? raw.size : undefined,
});

const parseDriveError = async (resp: Response, fallback: string): Promise<string> => {
  try {
    const data = await resp.json();
    const apiMessage = data?.error?.message;
    if (typeof apiMessage === 'string' && apiMessage.trim().length > 0) {
      return apiMessage;
    }
  } catch {
    // Ignore non-JSON error bodies
  }
  return fallback;
};

export const listGuideCopiesInGoogleDrive = async (
  accessToken: string
): Promise<DriveGuideFile[]> => {
  const query = "mimeType='application/pdf' and trashed=false";
  const params = new URLSearchParams({
    q: query,
    orderBy: 'modifiedTime desc',
    pageSize: '10',
    fields: 'files(id,name,webViewLink,modifiedTime,size)',
  });

  const resp = await fetch(`https://www.googleapis.com/drive/v3/files?${params.toString()}`, {
    method: 'GET',
    headers: {
      Authorization: `Bearer ${accessToken}`,
    },
  });

  if (resp.status === 401) {
    cachedAccessToken = null;
    throw new GoogleDriveAuthError();
  }

  if (!resp.ok) {
    throw new Error(await parseDriveError(resp, 'Unable to read saved copies from Google Drive.'));
  }

  const data = await resp.json();
  const files = Array.isArray(data?.files) ? data.files : [];
  return files.map(sanitizeDriveFile).filter((f: DriveGuideFile) => f.id.length > 0);
};

export interface UploadPdfToDriveOptions {
  pdfBlob: Blob;
  fileName: string;
  accessToken: string;
  existingFileId?: string;
}

export const uploadPdfCopyToGoogleDrive = async ({
  pdfBlob,
  fileName,
  accessToken,
  existingFileId,
}: UploadPdfToDriveOptions): Promise<DriveGuideFile> => {
  const safeName = fileName.trim().endsWith('.pdf')
    ? fileName.trim()
    : `${fileName.trim() || 'NetSec-Tool-Ubuntu-Installation-Guide'}.pdf`;

  const metadata = {
    name: safeName,
    mimeType: 'application/pdf',
    description: 'NetSec Tool On-Premise Ubuntu Installation Guide (.PDF)',
  };

  const boundary = `netsec_drive_boundary_${Date.now()}_${Math.random().toString(36).slice(2, 10)}`;
  const delimiter = `--${boundary}\r\n`;
  const closeDelimiter = `\r\n--${boundary}--`;

  const metadataPart =
    `${delimiter}` +
    `Content-Type: application/json; charset=UTF-8\r\n\r\n` +
    `${JSON.stringify(metadata)}\r\n`;

  const mediaHeader =
    `${delimiter}` +
    `Content-Type: application/pdf\r\n\r\n`;

  const multipartBody = new Blob([metadataPart, mediaHeader, pdfBlob, closeDelimiter], {
    type: `multipart/related; boundary=${boundary}`,
  });

  const isUpdate = Boolean(existingFileId);
  const endpoint = isUpdate
    ? `https://www.googleapis.com/upload/drive/v3/files/${encodeURIComponent(existingFileId!)}?uploadType=multipart&fields=id,name,webViewLink,modifiedTime,size`
    : 'https://www.googleapis.com/upload/drive/v3/files?uploadType=multipart&fields=id,name,webViewLink,modifiedTime,size';

  const resp = await fetch(endpoint, {
    method: isUpdate ? 'PATCH' : 'POST',
    headers: {
      Authorization: `Bearer ${accessToken}`,
      'Content-Type': `multipart/related; boundary=${boundary}`,
    },
    body: multipartBody,
  });

  if (resp.status === 401) {
    cachedAccessToken = null;
    throw new GoogleDriveAuthError();
  }

  if (!resp.ok) {
    throw new Error(
      await parseDriveError(resp, 'Failed to save NetSec-Tool-Ubuntu-Installation-Guide.pdf to Google Drive.')
    );
  }

  const created = await resp.json();
  return sanitizeDriveFile(created);
};

export const deleteGuideCopyFromGoogleDrive = async (
  fileId: string,
  accessToken: string
): Promise<void> => {
  const resp = await fetch(
    `https://www.googleapis.com/drive/v3/files/${encodeURIComponent(fileId)}`,
    {
      method: 'DELETE',
      headers: {
        Authorization: `Bearer ${accessToken}`,
      },
    }
  );

  if (resp.status === 401) {
    cachedAccessToken = null;
    throw new GoogleDriveAuthError();
  }

  if (!resp.ok && resp.status !== 204) {
    throw new Error(await parseDriveError(resp, 'Failed to delete the file from Google Drive.'));
  }
};
