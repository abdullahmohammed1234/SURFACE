import * as React from 'react';
import { cva } from 'class-variance-authority';
import type { VariantProps } from 'class-variance-authority';
import { cn } from '@/lib/utils';

export const badgeVariants = cva(
  'inline-flex items-center gap-1.5 whitespace-nowrap rounded-sm border px-1.5 py-0.5 text-[10px] font-medium uppercase tracking-[0.08em] [&_svg]:size-3 [&_svg]:shrink-0',
  {
    variants: {
      variant: {
        default: 'border-border-strong bg-surface-3 text-foreground',
        secondary: 'border-border bg-surface-2 text-muted-foreground',
        outline: 'border-border-strong bg-transparent text-muted-foreground',
        danger: 'border-danger/40 bg-danger-soft text-danger-text',
        warning: 'border-warning/40 bg-warning-soft text-warning-text',
        info: 'border-info/40 bg-info-soft text-info-text',
        success: 'border-success/40 bg-success-soft text-success-text',
      },
    },
    defaultVariants: { variant: 'default' },
  },
);

export interface BadgeProps extends React.HTMLAttributes<HTMLSpanElement>, VariantProps<typeof badgeVariants> {}

export function Badge({ className, variant, ...props }: BadgeProps) {
  return <span className={cn(badgeVariants({ variant }), className)} {...props} />;
}
