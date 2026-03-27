export default function GlowPanel({ children, className = "" }) {
  return (
    <div
      className={`relative overflow-hidden rounded-2xl border border-slate-200/70 bg-white/80 shadow-[0_0_0_1px_rgba(59,130,246,.22),0_20px_40px_rgba(30,64,175,.2)] backdrop-blur ${className}`}
    >
      <div className="pointer-events-none absolute -right-12 -top-12 h-28 w-28 rounded-full bg-sky-300/35 blur-2xl" />
      <div className="pointer-events-none absolute -bottom-14 -left-14 h-32 w-32 rounded-full bg-indigo-300/30 blur-2xl" />
      <div className="relative">{children}</div>
    </div>
  );
}
