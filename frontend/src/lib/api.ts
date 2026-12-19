/**
 * API configuration for frontend.
 *
 * Development: uses Vite proxy (/api -> localhost:5001)
 * Production: uses PUBLIC_API_URL environment variable
 */

// In Astro, public env vars must be prefixed with PUBLIC_
// Set this in .env or deployment config
const API_BASE = import.meta.env.PUBLIC_API_URL || '';

export function apiUrl(path: string): string {
  // Ensure path starts with /
  const cleanPath = path.startsWith('/') ? path : `/${path}`;
  return `${API_BASE}${cleanPath}`;
}

// Convenience wrapper for fetch with API base
export async function apiFetch(path: string, options?: RequestInit): Promise<Response> {
  return fetch(apiUrl(path), {
    ...options,
    credentials: 'include', // Include cookies for session
  });
}
