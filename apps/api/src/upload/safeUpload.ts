import { AppError } from '../lib/errors.js';
import { sha256Hex } from '../lib/ids.js';

/**
 * Safe file upload handling foundations. P0 does not expose an upload route,
 * but any future upload route must pass files through `validateUpload`.
 *
 * Allowed inputs for P0 engines are data files only (dependency manifests and
 * JSON config snapshots). Executables, archives and HTML are rejected.
 */
export const UPLOAD_POLICY = {
  maxBytes: 2 * 1024 * 1024,
  allowedExtensions: ['.json', '.lock', '.txt', '.yaml', '.yml', '.csv'],
  allowedMimeTypes: [
    'application/json',
    'text/plain',
    'text/csv',
    'application/yaml',
    'application/x-yaml',
    'application/octet-stream',
  ],
} as const;

export interface IncomingUpload {
  filename: string;
  mimeType: string;
  size: number;
  content: Buffer;
}

export interface ValidatedUpload {
  /** Safe display name. Never used as a path on disk. */
  filename: string;
  extension: string;
  size: number;
  contentHash: string;
  content: Buffer;
}

const SAFE_NAME = /^[A-Za-z0-9][A-Za-z0-9._-]{0,119}$/;

/** Validate and hash an upload. Throws AppError with a 4xx status on a policy violation. */
export function validateUpload(file: IncomingUpload): ValidatedUpload {
  if (!file || !Buffer.isBuffer(file.content)) {
    throw new AppError(400, 'BAD_REQUEST', 'Upload content is missing.');
  }
  if (file.size !== file.content.length) {
    throw new AppError(400, 'BAD_REQUEST', 'Upload size does not match its content.');
  }
  if (file.size === 0) {
    throw new AppError(400, 'BAD_REQUEST', 'Upload is empty.');
  }
  if (file.size > UPLOAD_POLICY.maxBytes) {
    throw new AppError(413, 'PAYLOAD_TOO_LARGE', `Upload exceeds the ${UPLOAD_POLICY.maxBytes} byte limit.`);
  }
  if (file.filename.includes('\0') || file.filename.includes('..') || !SAFE_NAME.test(file.filename)) {
    throw new AppError(400, 'BAD_REQUEST', 'Upload filename is not allowed. Use letters, numbers, dots, dashes and underscores.');
  }
  const lower = file.filename.toLowerCase();
  const extension = UPLOAD_POLICY.allowedExtensions.find((ext) => lower.endsWith(ext));
  if (!extension) {
    throw new AppError(415, 'UNSUPPORTED_MEDIA_TYPE', `File type is not allowed. Allowed extensions: ${UPLOAD_POLICY.allowedExtensions.join(', ')}.`);
  }
  if (!(UPLOAD_POLICY.allowedMimeTypes as readonly string[]).includes(file.mimeType)) {
    throw new AppError(415, 'UNSUPPORTED_MEDIA_TYPE', `MIME type "${file.mimeType}" is not allowed.`);
  }
  // Reject binary content that hides behind an allowed extension (NUL bytes).
  if (file.content.includes(0)) {
    throw new AppError(415, 'UNSUPPORTED_MEDIA_TYPE', 'File looks binary. Only text-based data files are accepted.');
  }
  return {
    filename: file.filename,
    extension,
    size: file.size,
    contentHash: sha256Hex(file.content),
    content: file.content,
  };
}
