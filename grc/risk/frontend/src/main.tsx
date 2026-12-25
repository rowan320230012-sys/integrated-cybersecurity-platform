import { StrictMode } from "react";
import { createRoot } from "react-dom/client";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { BrowserRouter } from "react-router";
import "@fontsource/ibm-plex-sans/latin-400.css";
import "@fontsource/ibm-plex-sans/latin-500.css";
import "@fontsource/ibm-plex-sans/latin-600.css";
import "@fontsource/ibm-plex-mono/latin-400.css";
import "@fontsource/ibm-plex-mono/latin-500.css";
import "./app.css";
import { App } from "./App";
import type { ApiError } from "./lib/api";
import { ToastProvider } from "./ui/Toast";

const client = new QueryClient({
  defaultOptions: {
    queries: {
      staleTime: 5_000,
      // Trying again helps when the service is away, not when it refused.
      retry: (times, error) => times < 2 && [0, 502, 503].includes((error as ApiError).status),
    },
  },
});

createRoot(document.getElementById("root")!).render(
  <StrictMode>
    <QueryClientProvider client={client}>
      <ToastProvider>
        <BrowserRouter basename="/app"><App /></BrowserRouter>
      </ToastProvider>
    </QueryClientProvider>
  </StrictMode>,
);
