import React, { createContext, useContext, useState } from 'react';
import { cn } from '../../lib/utils';

const TabsContext = createContext({
  activeTab: '',
  setActiveTab: () => {},
});

export function Tabs({ defaultValue, value, onValueChange, className, children, ...props }) {
  const [currentTab, setCurrentTab] = useState(value || defaultValue);

  const handleTabChange = (val) => {
    if (value === undefined) {
      setCurrentTab(val);
    }
    onValueChange?.(val);
  };

  const active = value !== undefined ? value : currentTab;

  return (
    <TabsContext.Provider value={{ activeTab: active, setActiveTab: handleTabChange }}>
      <div className={cn("w-full", className)} {...props}>
        {children}
      </div>
    </TabsContext.Provider>
  );
}

export function TabsList({ className, children, ...props }) {
  return (
    <div
      className={cn(
        "inline-flex h-10 items-center justify-center rounded-lg bg-[#EEF5F3] p-1 text-[#5C8374] border border-[#D9E7E3]",
        className
      )}
      {...props}
    >
      {children}
    </div>
  );
}

export function TabsTrigger({ value, className, children, ...props }) {
  const { activeTab, setActiveTab } = useContext(TabsContext);
  const isActive = activeTab === value;

  return (
    <button
      type="button"
      onClick={() => setActiveTab(value)}
      className={cn(
        "inline-flex items-center justify-center whitespace-nowrap rounded-md px-3 py-1.5 text-sm font-medium transition-all focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#183D3D] disabled:pointer-events-none disabled:opacity-50",
        isActive
          ? "bg-white text-[#040D12] shadow-sm font-semibold"
          : "text-[#5C8374] hover:text-[#040D12] hover:bg-white/50",
        className
      )}
      {...props}
    >
      {children}
    </button>
  );
}

export function TabsContent({ value, className, children, ...props }) {
  const { activeTab } = useContext(TabsContext);
  if (activeTab !== value) return null;

  return (
    <div className={cn("mt-4 focus-visible:outline-none", className)} {...props}>
      {children}
    </div>
  );
}
