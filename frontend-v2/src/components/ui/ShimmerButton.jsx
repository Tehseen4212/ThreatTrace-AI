import React from 'react';
import { Loader2 } from 'lucide-react';

export function ShimmerButton({
  children,
  onClick,
  isLoading = false,
  loadingText = 'Exporting...',
  disabled = false,
  className = '',
  icon: Icon,
  variant = 'default',
  size = 'md',
  ...props
}) {
  const baseClasses =
    'relative inline-flex items-center justify-center font-medium rounded-xl overflow-hidden transition-all duration-300 focus:outline-none focus:ring-2 focus:ring-[#183D3D] focus:ring-offset-2 disabled:opacity-60 disabled:cursor-not-allowed shadow-sm active:scale-[0.98] cursor-pointer';

  const sizeClasses = {
    sm: 'px-3.5 py-1.5 text-xs gap-1.5',
    md: 'px-4 py-2.5 text-sm gap-2',
    lg: 'px-6 py-3 text-base gap-2.5',
  }[size] || 'px-4 py-2.5 text-sm gap-2';

  const variantClasses = {
    default:
      'bg-[#183D3D] hover:bg-[#040D12] text-white border border-[#5C8374]/30 hover:border-[#93B1A6]/50',
    primary:
      'bg-gradient-to-r from-[#183D3D] via-[#0E2828] to-[#183D3D] text-white border border-[#4FBE8D]/40 hover:border-[#4FBE8D]',
    secondary:
      'bg-[#EEF5F3] hover:bg-[#D9E7E3] text-[#040D12] border border-[#D9E7E3] hover:border-[#93B1A6]',
    outline:
      'bg-white hover:bg-[#EEF5F3] text-[#183D3D] border border-[#D9E7E3] hover:border-[#5C8374]',
    ghost:
      'bg-transparent hover:bg-[#EEF5F3] text-[#183D3D]',
  }[variant] || 'bg-[#183D3D] text-white';

  return (
    <button
      onClick={onClick}
      disabled={disabled || isLoading}
      className={`${baseClasses} ${sizeClasses} ${variantClasses} ${className}`}
      {...props}
    >
      {/* Magic UI Animated Shimmer Layer */}
      {isLoading && (
        <div
          className="absolute inset-0 -translate-x-full animate-[shimmer_1.5s_infinite] bg-gradient-to-r from-transparent via-white/20 to-transparent pointer-events-none"
          style={{
            backgroundImage:
              'linear-gradient(90deg, rgba(255,255,255,0) 0%, rgba(255,255,255,0.25) 50%, rgba(255,255,255,0) 100%)',
            backgroundSize: '200% 100%',
          }}
        />
      )}

      {/* Subtle border glow on hover */}
      <span className="absolute inset-0 rounded-xl bg-white/5 opacity-0 hover:opacity-100 transition-opacity pointer-events-none" />

      {/* Icon / Loading Spinner */}
      {isLoading ? (
        <Loader2 className="w-4 h-4 animate-spin flex-shrink-0" />
      ) : Icon ? (
        <Icon className="w-4 h-4 flex-shrink-0" />
      ) : null}

      {/* Button Text */}
      <span className="relative z-10 font-medium">
        {isLoading ? loadingText : children}
      </span>
    </button>
  );
}
