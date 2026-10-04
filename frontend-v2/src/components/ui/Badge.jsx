import React from 'react';
import { cn } from '../../lib/utils';

export function Badge({
  className,
  variant = 'default',
  children,
  ...props
}) {
  const variants = {
    default: "bg-[#183D3D] text-white border-transparent",
    secondary: "bg-[#93B1A6]/20 text-[#183D3D] border-[#93B1A6]/30",
    outline: "text-[#183D3D] border-[#D9E7E3] bg-transparent",
    muted: "bg-[#EEF5F3] text-[#5C8374] border-[#D9E7E3]",

    // Universal Semantic Badge Taxonomy (Mandatory exact colors)
    observed: "bg-[#4FBE8D]/15 text-[#183D3D] border-[#4FBE8D]/50 font-medium",
    reconstructed: "bg-[#E0A64D]/15 text-[#7A4B00] border-[#E0A64D]/50 font-medium",
    predicted: "bg-[#A78BFA]/15 text-[#5B21B6] border-[#A78BFA]/50 font-medium",
    critical: "bg-[#F0616F]/15 text-[#9E1A27] border-[#F0616F]/50 font-semibold",
    info: "bg-[#5AA9E6]/15 text-[#0F568C] border-[#5AA9E6]/50 font-medium",
    success: "bg-[#52C97A]/15 text-[#14532D] border-[#52C97A]/50 font-medium",
    disabled: "bg-[#45605C]/15 text-[#45605C] border-[#45605C]/30",
  };

  return (
    <div
      className={cn(
        "inline-flex items-center rounded-full border px-2.5 py-0.5 text-xs transition-colors focus:outline-none focus:ring-2 focus:ring-[#183D3D]",
        variants[variant] || variants.default,
        className
      )}
      {...props}
    >
      {children}
    </div>
  );
}
