import React from 'react';
import { cn } from '../../lib/utils';

export const Button = React.forwardRef(({
  className,
  variant = 'primary',
  size = 'default',
  disabled = false,
  children,
  ...props
}, ref) => {
  const baseStyles = "inline-flex items-center justify-center font-medium transition-all duration-200 focus:outline-none focus:ring-2 focus:ring-offset-2 disabled:opacity-50 disabled:cursor-not-allowed rounded-lg active:scale-[0.98]";

  const variants = {
    primary: "bg-[#183D3D] text-white hover:bg-[#183D3D]/90 focus:ring-[#183D3D] shadow-sm",
    secondary: "bg-[#93B1A6] text-[#040D12] hover:bg-[#93B1A6]/80 focus:ring-[#5C8374]",
    outline: "border border-[#D9E7E3] bg-transparent text-[#040D12] hover:bg-[#EEF5F3] focus:ring-[#183D3D]",
    ghost: "bg-transparent text-[#040D12] hover:bg-[#EEF5F3] focus:ring-[#93B1A6]",
    danger: "bg-[#F0616F] text-white hover:bg-[#F0616F]/90 focus:ring-[#F0616F]",
    subtle: "bg-[#EEF5F3] text-[#183D3D] hover:bg-[#D9E7E3] focus:ring-[#183D3D]",
  };

  const sizes = {
    sm: "px-3 py-1.5 text-xs",
    default: "px-4 py-2 text-sm",
    lg: "px-6 py-3 text-base font-semibold",
    icon: "p-2",
  };

  return (
    <button
      ref={ref}
      disabled={disabled}
      className={cn(baseStyles, variants[variant], sizes[size], className)}
      {...props}
    >
      {children}
    </button>
  );
});

Button.displayName = 'Button';
