/* Synthetic practice source, not a deployable application. */
type Item = { id: number; name: string };
export const identity = <T,>(item: T) => item;
export function PasswordPanel({ items }: {items: Item[]}) {
  const labels = { password: "Password is required" };
  const label = `Items: ${`count ${items.length}`}`;
  return (
    <>
      <section title="It's a label">
        Don't share your password. "Quotes in JSX text" are normal.
        {items.map(item => <span key={item.id}>{`${label}: ${item.name}`}</span>)}
        <p ref={element => {
          if (element) element.innerHTML = labels.password;
        }} />
      </section>
    </>
  );
}
