import { useCallback, useRef, useState } from 'react';
import { motion } from 'framer-motion';
import type { FileType } from '../types/api';
import { FileTypeBadge, fileTypeFromName } from './FileTypeBadge';

export interface PendingFile {
  id: string;
  file: File;
  fileType: FileType;
}

const ALLOWED_EXTENSIONS = ['.tf', '.yaml', '.yml'];
const MAX_FILE_BYTES = 2 * 1024 * 1024;
const MAX_FILES = 10;

function extensionOf(name: string): string {
  const index = name.lastIndexOf('.');
  return index === -1 ? '' : name.slice(index).toLowerCase();
}

function formatBytes(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(1)} MB`;
}

interface Props {
  files: PendingFile[];
  onChange: (files: PendingFile[]) => void;
  disabled?: boolean;
}

/**
 * Drag-and-drop upload area with client-side validation.
 * The same rules are enforced again on the server; this is only fast feedback.
 */
export function UploadDropzone({ files, onChange, disabled }: Props) {
  const [dragging, setDragging] = useState(false);
  const [errors, setErrors] = useState<string[]>([]);
  const inputRef = useRef<HTMLInputElement>(null);

  const addFiles = useCallback(
    (incoming: FileList | File[]) => {
      const problems: string[] = [];
      const accepted: PendingFile[] = [...files];

      for (const file of Array.from(incoming)) {
        const extension = extensionOf(file.name);
        if (!ALLOWED_EXTENSIONS.includes(extension)) {
          problems.push(`${file.name}: only ${ALLOWED_EXTENSIONS.join(', ')} files are accepted.`);
          continue;
        }
        if (file.size === 0) {
          problems.push(`${file.name}: the file is empty.`);
          continue;
        }
        if (file.size > MAX_FILE_BYTES) {
          problems.push(`${file.name}: ${formatBytes(file.size)} exceeds the 2 MB limit.`);
          continue;
        }
        if (accepted.some((entry) => entry.file.name === file.name)) {
          problems.push(`${file.name}: already in the list.`);
          continue;
        }
        if (accepted.length >= MAX_FILES) {
          problems.push(`Maximum ${MAX_FILES} files per scan.`);
          break;
        }
        accepted.push({
          id: `${file.name}-${file.size}-${file.lastModified}`,
          file,
          fileType: fileTypeFromName(file.name),
        });
      }

      setErrors(problems);
      onChange(accepted);
    },
    [files, onChange],
  );

  function removeFile(id: string) {
    setErrors([]);
    onChange(files.filter((entry) => entry.id !== id));
  }

  return (
    <div className="space-y-4">
      <motion.div
        onDragOver={(event) => {
          event.preventDefault();
          if (!disabled) setDragging(true);
        }}
        onDragLeave={() => setDragging(false)}
        onDrop={(event) => {
          event.preventDefault();
          setDragging(false);
          if (!disabled && event.dataTransfer.files.length) addFiles(event.dataTransfer.files);
        }}
        onClick={() => !disabled && inputRef.current?.click()}
        onKeyDown={(event) => {
          if (event.key === 'Enter' || event.key === ' ') {
            event.preventDefault();
            if (!disabled) inputRef.current?.click();
          }
        }}
        role="button"
        tabIndex={0}
        aria-label="Upload Terraform or Kubernetes files"
        animate={{ scale: dragging ? 1.01 : 1 }}
        className={`flex cursor-pointer flex-col items-center justify-center gap-3 rounded-lg border border-dashed px-6 py-12 text-center transition ${
          dragging
            ? 'border-white/30 bg-white/[0.05]'
            : 'border-white/10 bg-ink-900/60 hover:border-white/25 hover:bg-ink-900'
        } ${disabled ? 'pointer-events-none opacity-60' : ''}`}
      >
        <span className="flex h-11 w-11 items-center justify-center rounded-md border border-white/15 bg-white/[0.04] text-zinc-300">
          <svg viewBox="0 0 24 24" className="h-6 w-6" fill="none" stroke="currentColor" strokeWidth="1.7">
            <path d="M12 16V4m0 0L7.5 8.5M12 4l4.5 4.5" />
            <path d="M4 15v3a2 2 0 002 2h12a2 2 0 002-2v-3" />
          </svg>
        </span>
        <div>
          <p className="text-sm font-semibold text-white">
            Drag &amp; drop files here, or click to browse
          </p>
          <p className="mt-1 text-xs text-zinc-500">
            .tf, .yaml, .yml · up to {MAX_FILES} files · 2 MB each
          </p>
        </div>
        <input
          ref={inputRef}
          type="file"
          multiple
          accept=".tf,.yaml,.yml"
          className="hidden"
          onChange={(event) => {
            if (event.target.files?.length) addFiles(event.target.files);
            event.target.value = ''; // allow re-selecting the same file
          }}
        />
      </motion.div>

      {errors.length > 0 && (
        <ul className="space-y-1 rounded-xl border border-rose-500/30 bg-rose-500/10 px-4 py-3 text-xs text-rose-200">
          {errors.map((error) => (
            <li key={error}>• {error}</li>
          ))}
        </ul>
      )}

      {files.length > 0 && (
        <ul className="space-y-2">
          {files.map((entry) => (
            <motion.li
              key={entry.id}
              initial={{ opacity: 0, x: -8 }}
              animate={{ opacity: 1, x: 0 }}
              exit={{ opacity: 0 }}
              className="flex items-center justify-between gap-3 rounded-xl border border-white/5 bg-white/[0.03] px-4 py-3"
            >
              <div className="flex min-w-0 items-center gap-3">
                <FileTypeBadge fileType={entry.fileType} />
                <div className="min-w-0">
                  <p className="truncate text-sm font-medium text-zinc-200">{entry.file.name}</p>
                  <p className="text-[11px] text-zinc-500">{formatBytes(entry.file.size)}</p>
                </div>
              </div>
              <button
                type="button"
                onClick={() => removeFile(entry.id)}
                disabled={disabled}
                className="rounded-lg px-2 py-1 text-xs font-semibold text-zinc-400 transition hover:bg-rose-500/10 hover:text-rose-300"
                aria-label={`Remove ${entry.file.name}`}
              >
                Remove
              </button>
            </motion.li>
          ))}
        </ul>
      )}
    </div>
  );
}
