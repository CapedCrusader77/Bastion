import { useEffect, useState } from 'react';

export interface ChatMessage {
  id: string;
  role: 'user' | 'assistant';
  content: string;
  createdAt?: number;
}

const CHAT_CHANGE_EVENT = 'bastion_chat_change';

let chatState = {
  open: false,
  messages: [] as ChatMessage[],
};

function emitChange(): void {
  window.dispatchEvent(new Event(CHAT_CHANGE_EVENT));
}

export function setChatOpen(open: boolean): void {
  chatState.open = open;
  emitChange();
}

export function toggleChat(): void {
  chatState.open = !chatState.open;
  emitChange();
}

export function pushChatMessage(role: 'user' | 'assistant', content: string): void {
  const newMessage: ChatMessage = {
    id: `${Date.now()}-${Math.random().toString(36).slice(2, 8)}`,
    role,
    content,
    createdAt: Date.now(),
  };
  chatState.messages = [...chatState.messages, newMessage];
  emitChange();
}

export function clearChat(): void {
  chatState.messages = [];
  emitChange();
}

export function useChat(): { open: boolean; messages: ChatMessage[] } {
  const [state, setState] = useState(chatState);

  useEffect(() => {
    const handler = () => setState({ ...chatState });
    window.addEventListener(CHAT_CHANGE_EVENT, handler);
    return () => {
      window.removeEventListener(CHAT_CHANGE_EVENT, handler);
    };
  }, []);

  return state;
}

