import { ArrowLeft } from "lucide-react";
import { type ReactNode, useEffect, useRef } from "react";
import { BusyButton } from "@/components/form/BusyButton";

/** The title of a step reached from the welcome screen. Takes focus when the step opens. */
export function ScreenHeading({
  title,
  busy,
  onBack,
  children,
}: {
  title: string;
  busy: boolean;
  onBack: () => void;
  children: ReactNode;
}) {
  const heading = useRef<HTMLHeadingElement>(null);
  useEffect(() => heading.current?.focus(), []);
  return (
    <div className="mb-7">
      <BusyButton
        variant="ghost"
        size="sm"
        busy={busy}
        onClick={() => !busy && onBack()}
        className="mb-4 -ml-2.5 text-muted-foreground"
      >
        <ArrowLeft aria-hidden />
        Back
      </BusyButton>
      <h1 ref={heading} tabIndex={-1} className="font-semibold text-2xl tracking-tight outline-none">
        {title}
      </h1>
      <div className="mt-2 text-muted-foreground leading-relaxed">{children}</div>
    </div>
  );
}
