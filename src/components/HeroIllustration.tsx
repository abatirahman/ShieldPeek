"use client";

import React from "react";
import { motion, useReducedMotion } from "motion/react";

interface HeroIllustrationProps {
  scanning?: boolean;
}

/**
 * Original geometric SVG illustration of a shield inspecting a website window.
 * Animates gently only while `scanning` is active and respects prefers-reduced-motion.
 */
export function HeroIllustration({ scanning = false }: HeroIllustrationProps) {
  const prefersReduced = useReducedMotion();
  const shouldAnimate = scanning && !prefersReduced;

  return (
    <svg
      viewBox="0 0 280 210"
      fill="none"
      xmlns="http://www.w3.org/2000/svg"
      className="w-full max-w-[260px] h-auto select-none"
      aria-hidden="true"
    >
      {/* Solid geometric card backing (sun accent) */}
      <rect x="24" y="22" width="212" height="156" rx="18" fill="#FFC93C" />

      {/* Browser window */}
      <rect
        x="14"
        y="14"
        width="212"
        height="156"
        rx="16"
        fill="#FFFFFF"
        stroke="#1B1B3A"
        strokeWidth="3"
      />

      {/* Browser top bar */}
      <path
        d="M14 30C14 21.1634 21.1634 14 30 14H210C218.837 14 226 21.1634 226 30V44H14V30Z"
        fill="#FFF8EC"
        stroke="#1B1B3A"
        strokeWidth="3"
      />
      <circle cx="34" cy="29" r="5" fill="#FF6B4A" stroke="#1B1B3A" strokeWidth="2" />
      <circle cx="52" cy="29" r="5" fill="#FFC93C" stroke="#1B1B3A" strokeWidth="2" />
      <circle cx="70" cy="29" r="5" fill="#0FB5A6" stroke="#1B1B3A" strokeWidth="2" />

      {/* Address bar pill */}
      <rect
        x="88"
        y="22"
        width="122"
        height="14"
        rx="7"
        fill="#FFFFFF"
        stroke="#1B1B3A"
        strokeWidth="2"
      />

      {/* Security header & TLS rows inside browser */}
      <rect x="30" y="62" width="108" height="14" rx="7" fill="#E9E4FF" />
      <rect x="30" y="88" width="92" height="14" rx="7" fill="#0FB5A6" />
      <rect x="30" y="114" width="116" height="14" rx="7" fill="#FF6B4A" />
      <rect x="30" y="140" width="76" height="12" rx="6" fill="#E5DEC9" />

      {/* Gentle inspection scan bar — active ONLY while scanning */}
      {shouldAnimate && (
        <motion.rect
          x="26"
          y="56"
          width="124"
          height="4"
          rx="2"
          fill="#4F2BD9"
          initial={{ y: 0, opacity: 0.4 }}
          animate={{ y: [0, 88, 0], opacity: [0.4, 0.9, 0.4] }}
          transition={{ duration: 1.8, repeat: Infinity, ease: "easeInOut" }}
        />
      )}

      {/* Inspecting Shield Emblem */}
      <motion.g
        animate={
          shouldAnimate
            ? { y: [0, -4, 0] }
            : { y: 0 }
        }
        transition={
          shouldAnimate
            ? { duration: 1.6, repeat: Infinity, ease: "easeInOut" }
            : { duration: 0.2 }
        }
      >
        <path
          d="M210 72L254 90V128C254 156.5 234.8 180.4 210 189C185.2 180.4 166 156.5 166 128V90L210 72Z"
          fill="#0FB5A6"
          stroke="#1B1B3A"
          strokeWidth="3.5"
          strokeLinejoin="round"
        />
        <path
          d="M210 86L242 99V127C242 148.5 227.7 166.7 210 173.8C192.3 166.7 178 148.5 178 127V99L210 86Z"
          fill="#FFFFFF"
          stroke="#1B1B3A"
          strokeWidth="2.5"
          strokeLinejoin="round"
        />
        {/* Checkmark inside shield */}
        <path
          d="M196 128L206 138L225 117"
          stroke="#15803D"
          strokeWidth="5"
          strokeLinecap="round"
          strokeLinejoin="round"
        />
      </motion.g>
    </svg>
  );
}
