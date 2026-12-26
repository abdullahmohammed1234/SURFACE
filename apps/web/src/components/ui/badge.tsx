import * as React from 'react';
import { cva } from 'class-variance-authority';
import type { VariantProps } from 'class-variance-authority';
import { cn } from '@/lib/utils';

export const badgeVariants = cva(
  'inline-flex items-center gap-1.5 rounded-md border px-2 py-0.5 text-[11px] font-medium uppercase tracking-[0.06em] whitespace-nowrap [&_svg]:size-3 [&_svg]:shrink-0',
  {
    variants: {
      variant: {
        default: 'border-border-strong bg-surface-3 text-foreground',
        secondary: 'border-border bg-surface-2 text-muted-foreground',
        outline: 'border-border-strong bg-transparent text-muted-foreground',
        danger: 'border-danger/35 bg-danger-soft text-[#ff8a8e]',
        warning: 'border-warning/35 bg-warning-soft text-[#ffc56b]',
        info: 'border-info/35 bg-info-soft text-[#7fdcf0]',
        success: 'border-success/35 bg-success-soft text-[#6fe3ab]',
      },
    },
    defaultVariants: { variant: 'default' },
  },
);

export interface BadgeProps extends React.HTMLAttributes<HTMLSpanElement>, VariantProps<typeof badgeVariants> {}

export function Badge({ className, variant, ...props }: BadgeProps) {
  return <span className={cn(badgeVariants({ variant }), className)} {...props} />;
}
