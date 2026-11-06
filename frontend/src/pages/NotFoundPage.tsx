import { Link } from 'react-router-dom';
import { EmptyState } from '../components/States';

export function NotFoundPage() {
  return (
    <EmptyState
      icon="🧭"
      title="Page not found"
      description="The page you were looking for does not exist. Start from the upload page or browse the scan history."
      action={
        <div className="mt-2 flex gap-2">
          <Link to="/" className="btn-primary text-xs">
            Upload files
          </Link>
          <Link to="/scans" className="btn-ghost text-xs">
            Scan history
          </Link>
        </div>
      }
    />
  );
}
