import { createContext, useCallback, useContext, useState, type ReactNode } from "react";
import { CheckCircle2 } from "lucide-react";

const Context = createContext<(text: string) => void>(() => {});
export const useToast = () => useContext(Context);

export function ToastProvider({ children }: { children: ReactNode }) {
  const [text, setText] = useState<{ id: number; text: string } | null>(null);
  const show = useCallback((message: string) => {
    const id = Date.now();
    setText({ id, text: message });
    setTimeout(() => setText((now) => (now?.id === id ? null : now)), 4000);
  }, []);
  return (
    <Context.Provider value={show}>
      {children}
      <div className="toast-area" role="status">
        {text && <div className="toast" key={text.id}><CheckCircle2 size={18} aria-hidden /> {text.text}</div>}
      </div>
    </Context.Provider>
  );
}
