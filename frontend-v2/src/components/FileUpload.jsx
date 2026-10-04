import React, { useRef, useState } from 'react';
import { motion, AnimatePresence } from 'framer-motion';
import { Upload, FileText, CheckCircle2, X, AlertCircle } from 'lucide-react';
import { formatBytes } from '../lib/utils';

export function FileUpload({
  file,
  onFileSelect,
  onFileRemove,
  error,
  disabled = false,
}) {
  const [isDragOver, setIsDragOver] = useState(false);
  const fileInputRef = useRef(null);

  const handleDragOver = (e) => {
    e.preventDefault();
    e.stopPropagation();
    if (!disabled) setIsDragOver(true);
  };

  const handleDragLeave = (e) => {
    e.preventDefault();
    e.stopPropagation();
    setIsDragOver(false);
  };

  const handleDrop = (e) => {
    e.preventDefault();
    e.stopPropagation();
    setIsDragOver(false);
    if (disabled) return;

    if (e.dataTransfer.files && e.dataTransfer.files.length > 0) {
      const droppedFile = e.dataTransfer.files[0];
      onFileSelect(droppedFile);
    }
  };

  const handleInputChange = (e) => {
    if (e.target.files && e.target.files.length > 0) {
      onFileSelect(e.target.files[0]);
    }
  };

  return (
    <div className="w-full">
      <input
        ref={fileInputRef}
        type="file"
        accept=".pdf,application/pdf"
        className="hidden"
        onChange={handleInputChange}
        disabled={disabled}
      />

      <div
        onDragOver={handleDragOver}
        onDragLeave={handleDragLeave}
        onDrop={handleDrop}
        onClick={() => !file && !disabled && fileInputRef.current?.click()}
        className={`relative group rounded-2xl border-2 border-dashed transition-all duration-300 p-8 text-center flex flex-col items-center justify-center cursor-pointer min-h-[240px] ${
          isDragOver
            ? 'border-[#183D3D] bg-[#EEF5F3] scale-[1.01] shadow-md'
            : file
            ? 'border-[#93B1A6] bg-[#EEF5F3]/60'
            : error
            ? 'border-[#F0616F] bg-[#F0616F]/5'
            : 'border-[#D9E7E3] hover:border-[#93B1A6] hover:bg-[#EEF5F3]/40 bg-white'
        } ${disabled ? 'opacity-60 cursor-not-allowed' : ''}`}
      >
        <AnimatePresence mode="wait">
          {!file ? (
            <motion.div
              key="upload-prompt"
              initial={{ opacity: 0, y: 10 }}
              animate={{ opacity: 1, y: 0 }}
              exit={{ opacity: 0, y: -10 }}
              className="flex flex-col items-center space-y-3 pointer-events-none"
            >
              <motion.div
                animate={{
                  y: isDragOver ? -8 : 0,
                  scale: isDragOver ? 1.15 : 1,
                }}
                transition={{ type: "spring", stiffness: 300, damping: 20 }}
                className="w-16 h-16 rounded-2xl bg-[#EEF5F3] border border-[#D9E7E3] flex items-center justify-center text-[#183D3D] shadow-sm group-hover:bg-[#93B1A6]/20 transition-colors"
              >
                <Upload className="w-8 h-8 text-[#183D3D]" />
              </motion.div>

              <div className="space-y-1">
                <p className="text-base font-semibold text-[#040D12]">
                  Drag & drop your CTI report PDF here
                </p>
                <p className="text-xs text-[#5C8374]">
                  or <span className="text-[#183D3D] font-medium underline underline-offset-2">browse your computer</span>
                </p>
              </div>

              <div className="flex items-center gap-2 pt-2">
                <span className="inline-flex items-center text-[11px] font-medium text-[#5C8374] bg-[#EEF5F3] px-2.5 py-1 rounded-full border border-[#D9E7E3]">
                  PDF Only
                </span>
                <span className="inline-flex items-center text-[11px] font-medium text-[#5C8374] bg-[#EEF5F3] px-2.5 py-1 rounded-full border border-[#D9E7E3]">
                  Max 25 MB
                </span>
                <span className="inline-flex items-center text-[11px] font-medium text-[#5C8374] bg-[#EEF5F3] px-2.5 py-1 rounded-full border border-[#D9E7E3]">
                  Magic Bytes Checked
                </span>
              </div>
            </motion.div>
          ) : (
            <motion.div
              key="file-selected"
              initial={{ opacity: 0, scale: 0.9 }}
              animate={{ opacity: 1, scale: 1 }}
              exit={{ opacity: 0, scale: 0.9 }}
              className="w-full max-w-md bg-white border border-[#D9E7E3] rounded-xl p-4 shadow-sm flex items-center justify-between"
              onClick={(e) => e.stopPropagation()}
            >
              <div className="flex items-center space-x-3 overflow-hidden">
                <div className="w-10 h-10 rounded-lg bg-[#4FBE8D]/15 text-[#183D3D] flex items-center justify-center flex-shrink-0">
                  <FileText className="w-5 h-5 text-[#183D3D]" />
                </div>
                <div className="text-left truncate">
                  <p className="text-sm font-semibold text-[#040D12] truncate">
                    {file.name}
                  </p>
                  <p className="text-xs text-[#5C8374]">
                    {formatBytes(file.size)} • PDF Document
                  </p>
                </div>
              </div>

              <div className="flex items-center space-x-2 pl-2 flex-shrink-0">
                <div className="w-7 h-7 rounded-full bg-[#52C97A]/15 text-[#52C97A] flex items-center justify-center">
                  <CheckCircle2 className="w-4 h-4" />
                </div>
                {!disabled && (
                  <button
                    type="button"
                    onClick={(e) => {
                      e.stopPropagation();
                      onFileRemove();
                    }}
                    className="w-7 h-7 rounded-full hover:bg-[#F0616F]/15 text-[#5C8374] hover:text-[#F0616F] flex items-center justify-center transition-colors"
                    title="Remove file"
                  >
                    <X className="w-4 h-4" />
                  </button>
                )}
              </div>
            </motion.div>
          )}
        </AnimatePresence>
      </div>

      {error && (
        <motion.div
          initial={{ opacity: 0, y: -6 }}
          animate={{ opacity: 1, y: 0 }}
          className="mt-3 p-3 rounded-lg bg-[#F0616F]/10 border border-[#F0616F]/30 flex items-center gap-2 text-xs text-[#F0616F] font-medium"
        >
          <AlertCircle className="w-4 h-4 flex-shrink-0" />
          <span>{error}</span>
        </motion.div>
      )}
    </div>
  );
}
