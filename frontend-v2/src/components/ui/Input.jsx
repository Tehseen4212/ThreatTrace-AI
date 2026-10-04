import React from 'react';
import { cn } from '../../lib/utils';

export const Input = React.forwardRef(({ className, type = "text", ...props }, ref) => {
  return (
    <input
      type={type}
      className={cn(
        "flex h-10 w-full rounded-lg border border-[#D9E7E3] bg-white px-3 py-2 text-sm text-[#040D12] placeholder:text-[#5C8374]/60 focus:border-[#183D3D] focus:outline-none focus:ring-1 focus:ring-[#183D3D] disabled:cursor-not-allowed disabled:opacity-50 transition-colors",
        className
      )}
      ref={ref}
      {...props}
    />
  );
});

Input.displayName = 'Input';

export const Textarea = React.forwardRef(({ className, ...props }, ref) => {
  return (
    <textarea
      className={cn(
        "flex min-h-[80px] w-full rounded-lg border border-[#D9E7E3] bg-white px-3 py-2 text-sm text-[#040D12] placeholder:text-[#5C8374]/60 focus:border-[#183D3D] focus:outline-none focus:ring-1 focus:ring-[#183D3D] disabled:cursor-not-allowed disabled:opacity-50 transition-colors",
        className
      )}
      ref={ref}
      {...props}
    />
  );
});

Textarea.displayName = 'Textarea';
