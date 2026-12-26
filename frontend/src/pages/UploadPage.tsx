import { useEffect, useState } from 'react';
import { useNavigate } from 'react-router-dom';
import { motion } from 'framer-motion';
import { KeyRound, Plus, ShieldCheck } from 'lucide-react';
import { ApiError, getHealth, uploadScan } from '../api/client';
import { fileTypeFromName } from '../components/FileTypeBadge';
import { UploadDropzone, type PendingFile } from '../components/UploadDropzone';
import { ErrorState } from '../components/States';
import { ShimmerButton } from '../components/magic/ShimmerButton';
import { maskApiKey, openApiKeyModal, useApiKey } from '../lib/apiKey';
import type { HealthResponse } from '../types/api';
import sampleTerraform from '../../../sample_files/insecure_terraform.tf?raw';
import sampleKubernetes from '../../../sample_files/insecure_kubernetes.yaml?raw';

const SAMPLE_FILES = [
  { name: 'insecure_terraform.tf', content: sampleTerraform, note: 'public S3 · open SG · unencrypted RDS' },
  { name: 'insecure_kubernetes.yaml', content: sampleKubernetes, note: 'privileged · runAsRoot · hostPath' },
];

export function UploadPage() {
  const navigate = useNavigate();
  const apiKey = useApiKey();
  const [files, setFiles] = useState<PendingFile[]>([]);
  const [label, setLabel] = useState('');
  const [scanning, setScanning] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [health, setHealth] = useState<HealthResponse | null>(null);
  const [healthError, setHealthError] = useState(false);

  useEffect(() => {
    getHealth().then(setHealth).catch(() => setHealthError(true));
  }, []);

  function addSample(name: string, content: string) {
    if (files.some((entry) => entry.file.name === name)) return;
    const file = new File([content], name);
    setFiles((current) => [...current, { id: name, file, fileType: fileTypeFromName(name) }]);
  }

  async function handleScan() {
    if (files.length === 0) return;
    setScanning(true);
    setError(null);
    try {
      const scan = await uploadScan(
        files.map((entry) => entry.file),
        label,
        apiKey || undefined,
      );
      navigate(`/scans/${scan.id}`);
    } catch (caught) {
      setError(
        caught instanceof ApiError ? caught.message : 'The scan could not be started. Try again.',
      );
    } finally {
      setScanning(false);
    }
  }

  return (
    <div className="mx-auto max-w-3xl space-y-6">
      <header className="space-y-2">
        <motion.h1
          initial={{ opacity: 0, y: -6 }}
          animate={{ opacity: 1, y: 0 }}
          className="text-[26px] font-semibold tracking-[-0.02em] text-white sm:text-[32px]"
        >
          Check your infrastructure before you deploy it
        </motion.h1>
        <p className="text-sm text-zinc-400">
          Upload Terraform or Kubernetes files. Every finding is explained in plain language, with
          a realistic attack scenario and the exact code change that fixes it.
        </p>
      </header>

      {healthError && (
        <ErrorState
          title="Backend not reachable"
          message="The dashboard could not reach the API. Start the FastAPI server on port 8000 and reload."
        />
      )}

      {health && (
        <div className="flex flex-wrap items-center gap-2 text-[11px]">
          <span className="chip border border-emerald-500/30 bg-emerald-500/10 text-emerald-300">
            API {health.status}
          </span>
          <span className="chip border border-white/10 bg-white/5 text-zinc-400">
            scanner: {health.scanner_mode}
          </span>
          <span className="chip border border-white/10 bg-white/5 text-zinc-400">
            analysis: {apiKey ? 'gemini (your key)' : health.llm}
          </span>
          <span className="chip border border-white/10 bg-white/5 text-zinc-500">
            v{health.version}
          </span>
        </div>
      )}

      <section className="panel space-y-5 p-5 sm:p-6">
        <div className="flex flex-wrap items-end justify-between gap-3">
          <div className="min-w-0 flex-1">
            <label htmlFor="scan-label" className="label">
              Scan label (optional)
            </label>
            <input
              id="scan-label"
              value={label}
              onChange={(event) => setLabel(event.target.value)}
              maxLength={200}
              placeholder="e.g. payments stack — pre-release review"
              className="mt-2 w-full rounded-md border border-white/10 bg-ink-950 px-3 py-2 text-sm text-zinc-200 placeholder:text-zinc-600 focus:border-white/25 focus:outline-none"
            />
          </div>

          {/* Gemini key status inside the panel, right where it matters. */}
          <button
            type="button"
            onClick={openApiKeyModal}
            className={`flex shrink-0 items-center gap-2 rounded-md border px-3 py-2.5 font-mono text-[11px] font-medium transition ${
              apiKey
                ? 'border-emerald-500/30 bg-emerald-500/10 text-emerald-300 hover:border-emerald-500/50'
                : 'border-dashed border-white/15 bg-white/[0.02] text-zinc-400 hover:border-white/30 hover:text-zinc-100'
            }`}
          >
            {apiKey ? (
              <>
                <ShieldCheck className="h-3.5 w-3.5" aria-hidden="true" />
                AI explanations on · <span>{maskApiKey(apiKey)}</span>
              </>
            ) : (
              <>
                <KeyRound className="h-3.5 w-3.5" aria-hidden="true" />
                Add free Gemini key for AI explanations
              </>
            )}
          </button>
        </div>

        <UploadDropzone files={files} onChange={setFiles} disabled={scanning} />

        {error && <ErrorState title="Scan failed" message={error} />}

        <div className="flex flex-wrap items-center justify-between gap-3 border-t border-white/5 pt-4">
          <p className="text-xs text-zinc-500">
            {files.length === 0
              ? 'No files selected yet.'
              : `${files.length} file${files.length > 1 ? 's' : ''} ready to scan.`}
          </p>
          <ShimmerButton
            type="button"
            onClick={handleScan}
            disabled={files.length === 0 || scanning}
            variant="primary"
            className="min-w-[150px]"
          >
            {scanning ? (
              <>
                <span className="h-3.5 w-3.5 animate-spin rounded-full border-2 border-ink-950/30 border-t-ink-950" />
                Scanning…
              </>
            ) : (
              'Run security scan'
            )}
          </ShimmerButton>
        </div>

        {scanning && (
          <div className="space-y-2" aria-live="polite">
            <div className="skeleton h-3 w-2/3" />
            <div className="skeleton h-3 w-1/2" />
            <p className="text-[11px] text-zinc-500">
              Uploading, scanning and generating explanations for each finding…
            </p>
          </div>
        )}
      </section>

      <section className="panel p-5">
        <h2 className="text-sm font-semibold text-white">Don&apos;t have a file handy?</h2>
        <p className="mt-1 text-xs text-zinc-500">
          Add an intentionally vulnerable example to see the full flow.
        </p>
        <ul className="mt-3 grid gap-2 sm:grid-cols-2">
          {SAMPLE_FILES.map((sample) => (
            <li key={sample.name}>
              <button
                type="button"
                onClick={() => addSample(sample.name, sample.content)}
                disabled={scanning || files.some((entry) => entry.file.name === sample.name)}
                className="flex h-full w-full items-start justify-between gap-2 rounded-md border border-white/[0.08] bg-white/[0.02] px-3 py-2 text-left transition hover:border-white/25 disabled:cursor-default disabled:opacity-50"
              >
                <span className="min-w-0">
                  <span className="block truncate font-mono text-[11px] text-zinc-300">
                    {sample.name}
                  </span>
                  <span className="block text-[11px] text-zinc-500">{sample.note}</span>
                </span>
                <Plus className="h-3.5 w-3.5 shrink-0 text-zinc-500" aria-hidden="true" />
              </button>
            </li>
          ))}
        </ul>
      </section>
    </div>
  );
}
