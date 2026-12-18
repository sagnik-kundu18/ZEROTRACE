export function CyberBackground() {
  return (
    <div
      aria-hidden="true"
      className="pointer-events-none fixed inset-0 -z-10 overflow-hidden bg-[#060a10]"
    >
      {/* Drifting cyber grid masked toward the edges for legibility */}
      <div
        className="cyber-grid-layer absolute -inset-12 opacity-80"
        style={{
          maskImage: 'radial-gradient(ellipse 80% 70% at 50% 25%, #000 35%, transparent 100%)',
          WebkitMaskImage:
            'radial-gradient(ellipse 80% 70% at 50% 25%, #000 35%, transparent 100%)',
        }}
      />

      {/* Slow-drifting emerald radial glow */}
      <div
        className="cyber-glow-emerald absolute -top-40 left-[12%] h-[520px] w-[520px] rounded-full blur-[120px]"
        style={{
          background:
            'radial-gradient(circle, rgba(16, 185, 129, 0.16) 0%, rgba(16, 185, 129, 0.03) 55%, transparent 75%)',
        }}
      />

      {/* Slow-drifting cyan radial glow */}
      <div
        className="cyber-glow-cyan absolute -bottom-48 right-[10%] h-[560px] w-[560px] rounded-full blur-[130px]"
        style={{
          background:
            'radial-gradient(circle, rgba(6, 182, 212, 0.15) 0%, rgba(6, 182, 212, 0.03) 55%, transparent 75%)',
        }}
      />

      {/* Subtle top horizon hairline */}
      <div className="absolute inset-x-0 top-0 h-px bg-gradient-to-r from-transparent via-emerald-500/25 to-transparent" />
    </div>
  );
}
