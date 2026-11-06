import type { FileType } from '../types/api';

const STYLES: Record<FileType, { label: string; className: string; icon: string }> = {
  terraform: {
    label: 'Terraform',
    className: 'bg-purple-500/10 text-purple-300 border-purple-500/30',
    icon: '◈',
  },
  kubernetes: {
    label: 'Kubernetes',
    className: 'bg-blue-500/10 text-blue-300 border-blue-500/30',
    icon: '⎈',
  },
};

/** Distinguishes Terraform (.tf) from Kubernetes (.yaml/.yml) files. */
export function FileTypeBadge({ fileType }: { fileType: FileType }) {
  const style = STYLES[fileType] ?? STYLES.terraform;
  return (
    <span className={`chip border ${style.className}`}>
      <span aria-hidden="true">{style.icon}</span>
      {style.label}
    </span>
  );
}

/** Guesses the badge type from a file name (used before a scan exists). */
export function fileTypeFromName(name: string): FileType {
  return name.toLowerCase().endsWith('.tf') ? 'terraform' : 'kubernetes';
}
