import React from 'react';
import { ShieldCheck, GitBranch, Sparkles, AlertCircle, HelpCircle } from 'lucide-react';
import clsx from 'clsx';

export function EpistemicBadge({
  tier = 'OBSERVED',
  size = 'md',
  showIcon = true,
  className = '',
  customLabel = null
}) {
  const normalizedTier = (tier || 'OBSERVED').toUpperCase().replace(/[\s-]/g, '_');

  const configs = {
    OBSERVED: {
      label: customLabel || 'Observed / Verified',
      icon: ShieldCheck,
      classes: 'bg-[#E8F8F0] text-[#059669] border-[#4FBE8D] shadow-sm font-bold',
      dotColor: 'bg-[#059669]'
    },
    RECONSTRUCTED: {
      label: customLabel || 'Reconstructed / Inferred',
      icon: GitBranch,
      classes: 'bg-[#EFF6FF] text-[#2563EB] border-[#93C5FD] border-dashed font-semibold',
      dotColor: 'bg-[#2563EB]'
    },
    PREDICTED: {
      label: customLabel || 'Predicted / Probabilistic',
      icon: Sparkles,
      classes: 'bg-[#FAF5FF] text-[#7C3AED] border-[#D8B4FE] border-dotted font-semibold',
      dotColor: 'bg-[#7C3AED]'
    },
    INSUFFICIENT_EVIDENCE: {
      label: customLabel || 'Insufficient Evidence',
      icon: AlertCircle,
      classes: 'bg-[#F8FAFC] text-[#64748B] border-[#CBD5E1] border-dashed font-medium',
      dotColor: 'bg-[#64748B]'
    }
  };

  const config = configs[normalizedTier] || configs.OBSERVED;
  const IconComponent = config.icon;

  const sizeClasses = {
    sm: 'text-[10px] px-2 py-0.5 gap-1',
    md: 'text-xs px-2.5 py-1 gap-1.5',
    lg: 'text-sm px-3 py-1.5 gap-2'
  };

  return (
    <span
      className={clsx(
        'inline-flex items-center rounded-full border transition-all duration-200',
        config.classes,
        sizeClasses[size] || sizeClasses.md,
        className
      )}
    >
      {showIcon && <IconComponent className={size === 'sm' ? 'w-3 h-3' : 'w-3.5 h-3.5 flex-shrink-0'} />}
      <span>{config.label}</span>
    </span>
  );
}
