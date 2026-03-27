export default function ShimmerButton({
  children,
  className = "",
  type = "button",
  ...props
}) {
  return (
    <button
      type={type}
      className={`group relative inline-flex items-center justify-center overflow-hidden rounded-xl border border-slate-900/10 bg-slate-900 px-4 py-2 font-semibold text-white shadow-lg transition hover:scale-[1.02] hover:bg-slate-700 active:scale-[0.99] ${className}`}
      {...props}
    >
      <span className="pointer-events-none absolute inset-y-0 left-[-120%] w-1/2 -skew-x-12 bg-gradient-to-r from-transparent via-white/40 to-transparent transition-all duration-700 group-hover:left-[120%]" />
      <span className="relative">{children}</span>
    </button>
  );
}
