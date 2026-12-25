import { useMutation } from "@tanstack/react-query";
import { api, type ApiError } from "../lib/api";
import { Note } from "../ui/basic";
import { Form } from "../ui/Form";

export function Login({ onDone, ended }: { onDone: () => void; ended: boolean }) {
  const enter = useMutation<unknown, ApiError, string>({ mutationFn: (key) => api("session", { method: "POST", body: { key } }), onSuccess: onDone });
  return (
    <main className="login">
      <div className="panel">
        <img src="/app/favicon.svg" alt="" />
        <h1>GRC Platform</h1>
        <p className="soft">Risk management and compliance in one place.</p>
        {ended && !enter.error && <div style={{ marginTop: "1rem" }}><Note>Your session ended. Sign in again.</Note></div>}
        <Form fields={[{ name: "key", label: "Access key", type: "password", maxLength: 500, hint: "GRC_API_KEY (CISO) or ADMIN_API_KEY from the .env file" }]}
          submit="Sign in" busy={enter.isPending} error={enter.error} onSubmit={(body) => enter.mutate(body.key)} />
        <p className="note">All data in this system is synthetic.</p>
      </div>
    </main>
  );
}
