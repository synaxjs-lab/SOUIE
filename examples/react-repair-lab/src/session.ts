// Synthetic static review example; this is not a real session.
export function remember(value: string) {
  localStorage.setItem("session_token", value);
}
