import { scoreColor } from "@/lib/format";

export function ScoreGauge({
  score,
  status,
  size = 116,
}: {
  score: number | null | undefined;
  status?: string;
  size?: number;
}) {
  const val = score === null || score === undefined ? 0 : Math.max(0, Math.min(100, score));
  const hasScore = score !== null && score !== undefined;
  const stroke = 9;
  const radius = (size - stroke) / 2;
  const circumference = 2 * Math.PI * radius;
  const offset = circumference - (val / 100) * circumference;
  const color = scoreColor(score);

  return (
    <div className="relative inline-flex items-center justify-center" style={{ width: size, height: size }}>
      <svg width={size} height={size} className="-rotate-90">
        <circle
          cx={size / 2}
          cy={size / 2}
          r={radius}
          fill="none"
          stroke="#1F2733"
          strokeWidth={stroke}
        />
        {hasScore && (
          <circle
            cx={size / 2}
            cy={size / 2}
            r={radius}
            fill="none"
            stroke={color}
            strokeWidth={stroke}
            strokeDasharray={circumference}
            strokeDashoffset={offset}
            strokeLinecap="round"
            className="transition-all duration-500"
          />
        )}
      </svg>
      <div className="absolute inset-0 flex flex-col items-center justify-center text-center">
        <span className="text-2xl font-semibold tracking-tight tabular-nums text-[#EEF2F6]">
          {hasScore ? Math.round(val) : "—"}
        </span>
        <span className="text-[11px] font-medium" style={{ color }}>
          {status || (hasScore ? "/ 100" : "No Data")}
        </span>
      </div>
    </div>
  );
}
