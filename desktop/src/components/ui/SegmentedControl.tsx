export interface SegmentedOption<T extends string | number> {
  value: T;
  label: string;
}

interface SegmentedControlProps<T extends string | number> {
  value: T;
  options: ReadonlyArray<SegmentedOption<T>>;
  onChange: (value: T) => void;
  size?: "sm" | "md";
  fullWidth?: boolean;
  disabled?: boolean;
}

export function SegmentedControl<T extends string | number>({
  value,
  options,
  onChange,
  size = "sm",
  fullWidth = false,
  disabled = false,
}: SegmentedControlProps<T>) {
  return (
    <div
      className={`${
        fullWidth ? "flex w-full" : "inline-flex flex-wrap"
      } items-center rounded-lg border border-hairline bg-input p-0.5 gap-0.5 ${
        disabled ? "opacity-50" : ""
      }`}
    >
      {options.map((opt) => {
        const active = opt.value === value;
        return (
          <button
            key={String(opt.value)}
            type="button"
            disabled={disabled}
            onClick={() => onChange(opt.value)}
            className={`${
              fullWidth ? "flex-1 text-center" : ""
            } rounded-md font-medium active:scale-[0.97] transition-all duration-150 whitespace-nowrap disabled:cursor-not-allowed ${
              size === "sm" ? "px-2.5 py-1 text-[11px]" : "px-3 py-1.5 text-xs"
            } ${
              active
                ? "bg-accent/15 text-accent border border-accent/35 shadow-sm"
                : "text-inkSub hover:text-ink border border-transparent"
            }`}
          >
            {opt.label}
          </button>
        );
      })}
    </div>
  );
}
