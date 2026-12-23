import { cn } from "@/lib/utils";

/** The shield, L and keyhole of the application icon, drawn in the current theme. */
export function Mark({ className }: { className?: string }) {
  return (
    <svg aria-hidden viewBox="224 168 576 720" fill="none" className={className}>
      <path
        d="M512 196 776 330v212c0 146-104 238-264 298C352 780 248 688 248 542V330Z"
        className="stroke-primary"
        strokeWidth="48"
        strokeLinejoin="round"
      />
      <path
        d="M424 384v246h188"
        className="stroke-foreground"
        strokeWidth="60"
        strokeLinecap="round"
        strokeLinejoin="round"
      />
      <circle cx="600" cy="452" r="42" className="fill-emerald" />
    </svg>
  );
}

// Radius, resting angle of the gate, and stroke width of each disc.
const discs = [
  { radius: 118, rest: 152, width: 10 },
  { radius: 158, rest: -98, width: 14 },
  { radius: 204, rest: 64, width: 10 },
  { radius: 256, rest: -148, width: 18 },
  { radius: 316, rest: 38, width: 10 },
];

/**
 * The discs of a combination lock around the mark. Each has one gate cut into
 * it. The gates line up while a key is being derived.
 */
export function Scene({ aligned, className }: { aligned: boolean; className?: string }) {
  return (
    <svg
      aria-hidden
      viewBox="-340 -340 680 680"
      fill="none"
      preserveAspectRatio="xMidYMid slice"
      className={className}
    >
      <circle
        r={181}
        pathLength={300}
        strokeDasharray="0.6 4.4"
        strokeWidth={9}
        className="stroke-muted-foreground/45"
        transform="rotate(-90)"
      />
      {discs.map(({ radius, rest, width }, index) => (
        <g
          key={radius}
          className="origin-[0_0] transition-transform duration-[1400ms] ease-[cubic-bezier(0.3,0,0.1,1)]"
          style={{ transform: `rotate(${aligned ? 0 : rest}deg)`, transitionDelay: `${index * 70}ms` }}
        >
          <circle
            r={radius}
            pathLength={360}
            strokeDasharray={`${360 - 1500 / radius} ${1500 / radius}`}
            strokeDashoffset={-750 / radius}
            strokeWidth={width}
            className="stroke-border"
            transform="rotate(-90)"
          />
          <circle
            cy={-radius}
            r={4.5}
            className={cn("transition-colors duration-700", aligned ? "fill-emerald" : "fill-primary/70")}
          />
        </g>
      ))}
      <svg aria-hidden x="-52" y="-64" width="104" height="130" viewBox="0 0 104 130">
        <Mark />
      </svg>
    </svg>
  );
}
