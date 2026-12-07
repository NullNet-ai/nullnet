import { Navigate, useLocation } from 'react-router-dom';
import { useAuth } from '../AuthContext';

export default function RequireAuth({ children }: { children: React.ReactNode }) {
  const { pathname, search, hash } = useLocation();
  const { user, loading } = useAuth();
  if (loading) return null;
  if (!user) return <Navigate to="/login" replace state={{ returnTo: { pathname, search, hash } }} />;
  return <>{children}</>;
}
