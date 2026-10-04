import React from 'react';
import { ShieldAlert, Info, Database, Search, Sparkles } from 'lucide-react';
import { Button } from './Button';

export function EmptyState({
  icon: Icon = Info,
  title = 'No Data Available',
  description = 'There are currently no records or analysis artifacts available for this section.',
  actionLabel,
  onAction,
  variant = 'default', // 'default' | 'amber' | 'purple' | 'emerald'
  className = ''
}) {
  const variantStyles = {
    default: {
      bg: 'bg-[#EEF5F3]/60 border-[#D9E7E3]',
      iconBg: 'bg-[#183D3D]/10 text-[#183D3D] border-[#183D3D]/20',
      titleColor: 'text-[#040D12]',
      descColor: 'text-[#5C8374]'
    },
    amber: {
      bg: 'bg-amber-50/70 border-amber-200',
      iconBg: 'bg-amber-100 text-amber-800 border-amber-300',
      titleColor: 'text-amber-950',
      descColor: 'text-amber-800'
    },
    purple: {
      bg: 'bg-purple-50/70 border-purple-200',
      iconBg: 'bg-purple-100 text-purple-800 border-purple-300',
      titleColor: 'text-purple-950',
      descColor: 'text-purple-800'
    },
    emerald: {
      bg: 'bg-emerald-50/70 border-emerald-200',
      iconBg: 'bg-emerald-100 text-emerald-800 border-emerald-300',
      titleColor: 'text-emerald-950',
      descColor: 'text-emerald-800'
    }
  };

  const style = variantStyles[variant] || variantStyles.default;

  return (
    <div className={`p-8 sm:p-12 rounded-2xl border ${style.bg} flex flex-col items-center justify-center text-center space-y-3.5 shadow-2xs ${className}`}>
      <div className={`w-12 h-12 rounded-2xl flex items-center justify-center border ${style.iconBg} shadow-inner`}>
        <Icon className="w-6 h-6" />
      </div>
      <div className="max-w-md space-y-1">
        <h4 className={`text-sm font-bold tracking-tight ${style.titleColor}`}>
          {title}
        </h4>
        <p className={`text-xs ${style.descColor} leading-relaxed`}>
          {description}
        </p>
      </div>
      {actionLabel && onAction && (
        <Button
          size="sm"
          variant="outline"
          onClick={onAction}
          className="mt-2 text-xs font-semibold"
        >
          {actionLabel}
        </Button>
      )}
    </div>
  );
}
