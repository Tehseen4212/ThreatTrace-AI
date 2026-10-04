import React from 'react';
import { ShieldCheck, GitBranch, Sparkles, AlertTriangle, Info } from 'lucide-react';
import clsx from 'clsx';

export function EpistemicAlert({
  tier = 'OBSERVED',
  title,
  children,
  className = '',
  action = null
}) {
  const normalizedTier = (tier || 'OBSERVED').toUpperCase().replace(/[\s-]/g, '_');

  const configs = {
    OBSERVED: {
      defaultTitle: 'Observed / Verified Grounding',
      icon: ShieldCheck,
      containerClasses: 'bg-[#E8F8F0] border-[#4FBE8D] text-[#040D12]',
      iconColor: 'text-[#059669]',
      titleColor: 'text-[#065F46]',
      borderStyle: 'border-l-4 border-solid'
    },
    RECONSTRUCTED: {
      defaultTitle: 'Reconstructed / Inferred Tradecraft',
      icon: GitBranch,
      containerClasses: 'bg-[#EFF6FF] border-[#60A5FA] text-[#040D12]',
      iconColor: 'text-[#2563EB]',
      titleColor: 'text-[#1E40AF]',
      borderStyle: 'border-l-4 border-dashed'
    },
    PREDICTED: {
      defaultTitle: 'Predicted / Probabilistic Inference',
      icon: Sparkles,
      containerClasses: 'bg-[#FAF5FF] border-[#C084FC] text-[#040D12]',
      iconColor: 'text-[#7C3AED]',
      titleColor: 'text-[#6B21A8]',
      borderStyle: 'border-l-4 border-dotted'
    },
    INSUFFICIENT_EVIDENCE: {
      defaultTitle: 'Insufficient Evidence Disclaimer',
      icon: AlertTriangle,
      containerClasses: 'bg-[#F8FAFC] border-[#94A3B8] text-[#334155]',
      iconColor: 'text-[#64748B]',
      titleColor: 'text-[#1E293B]',
      borderStyle: 'border-l-4 border-dashed'
    }
  };

  const config = configs[normalizedTier] || configs.OBSERVED;
  const IconComponent = config.icon;

  return (
    <div
      className={clsx(
        'rounded-xl p-4 border shadow-sm flex items-start gap-3.5 transition-all',
        config.containerClasses,
        config.borderStyle,
        className
      )}
    >
      <IconComponent className={clsx('w-5 h-5 flex-shrink-0 mt-0.5', config.iconColor)} />
      <div className="flex-1 space-y-1">
        <h4 className={clsx('text-xs font-bold uppercase tracking-wider', config.titleColor)}>
          {title || config.defaultTitle}
        </h4>
        <div className="text-xs leading-relaxed text-[#040D12]/90">
          {children}
        </div>
      </div>
      {action && (
        <div className="flex-shrink-0 self-center">
          {action}
        </div>
      )}
    </div>
  );
}
