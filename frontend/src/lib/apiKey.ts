import { useEffect, useState } from 'react';

const STORAGE_KEY = 'bastion_gemini_api_key';
const KEY_CHANGE_EVENT = 'bastion_api_key_change';
const MODAL_CHANGE_EVENT = 'bastion_api_key_modal_change';

let modalOpen = false;

export function getApiKey(): string {
  try {
    return localStorage.getItem(STORAGE_KEY) || '';
  } catch {
    return '';
  }
}

export function setApiKey(key: string): void {
  try {
    const trimmed = key.trim();
    if (trimmed) {
      localStorage.setItem(STORAGE_KEY, trimmed);
    } else {
      localStorage.removeItem(STORAGE_KEY);
    }
  } catch {
    // localStorage might fail in restricted environments
  }
  window.dispatchEvent(new Event(KEY_CHANGE_EVENT));
}

export function clearApiKey(): void {
  try {
    localStorage.removeItem(STORAGE_KEY);
  } catch {
    // ignore
  }
  window.dispatchEvent(new Event(KEY_CHANGE_EVENT));
}

export function maskApiKey(key: string): string {
  if (!key) return '';
  if (key.length <= 8) return '••••••••';
  return `${key.slice(0, 4)}••••${key.slice(-4)}`;
}

export function openApiKeyModal(): void {
  modalOpen = true;
  window.dispatchEvent(new Event(MODAL_CHANGE_EVENT));
}

export function closeApiKeyModal(): void {
  modalOpen = false;
  window.dispatchEvent(new Event(MODAL_CHANGE_EVENT));
}

export function useApiKey(): string {
  const [key, setKey] = useState<string>(getApiKey);

  useEffect(() => {
    const handler = () => setKey(getApiKey());
    window.addEventListener(KEY_CHANGE_EVENT, handler);
    window.addEventListener('storage', handler);
    return () => {
      window.removeEventListener(KEY_CHANGE_EVENT, handler);
      window.removeEventListener('storage', handler);
    };
  }, []);

  return key;
}

export function useApiKeyModalOpen(): boolean {
  const [open, setOpen] = useState<boolean>(modalOpen);

  useEffect(() => {
    const handler = () => setOpen(modalOpen);
    window.addEventListener(MODAL_CHANGE_EVENT, handler);
    return () => {
      window.removeEventListener(MODAL_CHANGE_EVENT, handler);
    };
  }, []);

  return open;
}

