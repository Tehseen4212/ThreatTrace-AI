import React, { useEffect, useRef } from 'react';

export function CyberGlobe({ progress = 0, activeStage = 0 }) {
  const canvasRef = useRef(null);

  useEffect(() => {
    const canvas = canvasRef.current;
    if (!canvas) return;
    const ctx = canvas.getContext('2d');
    let animationFrameId;
    let rotation = 0;

    // Responsive sizing
    const width = 360;
    const height = 360;
    canvas.width = width * window.devicePixelRatio;
    canvas.height = height * window.devicePixelRatio;
    ctx.scale(window.devicePixelRatio, window.devicePixelRatio);

    // Fixed points on the sphere
    const numPoints = 48;
    const points = [];
    for (let i = 0; i < numPoints; i++) {
      const phi = Math.acos(-1 + (2 * i) / numPoints);
      const theta = Math.sqrt(numPoints * Math.PI) * phi;
      points.push({
        x: Math.cos(theta) * Math.sin(phi),
        y: Math.sin(theta) * Math.sin(phi),
        z: Math.cos(phi),
        pulse: Math.random() * Math.PI * 2,
        active: i % 3 === 0,
      });
    }

    const radius = 120;
    const centerX = width / 2;
    const centerY = height / 2;

    const render = () => {
      ctx.clearRect(0, 0, width, height);

      rotation += 0.008;

      // Draw subtle orbital rings
      ctx.save();
      ctx.strokeStyle = '#c0c9be';
      ctx.lineWidth = 1;
      ctx.setLineDash([4, 6]);

      // Outer bounding orbit
      ctx.beginPath();
      ctx.arc(centerX, centerY, radius + 24, 0, Math.PI * 2);
      ctx.stroke();

      // Latitude rings
      for (let lat = -60; lat <= 60; lat += 30) {
        const radLat = (lat * Math.PI) / 180;
        const rLat = radius * Math.cos(radLat);
        const yLat = centerY + radius * Math.sin(radLat);
        ctx.beginPath();
        ctx.ellipse(centerX, yLat, rLat, rLat * 0.28, 0, 0, Math.PI * 2);
        ctx.strokeStyle = '#d9e5de';
        ctx.stroke();
      }

      ctx.restore();

      // Transform and sort 3D points
      const transformed = points.map((p) => {
        // Rotate around Y axis
        const cosR = Math.cos(rotation);
        const sinR = Math.sin(rotation);
        const xRot = p.x * cosR - p.z * sinR;
        const zRot = p.x * sinR + p.z * cosR;

        // Slight tilt around X axis
        const tilt = 0.25;
        const yRot = p.y * Math.cos(tilt) - zRot * Math.sin(tilt);
        const finalZ = p.y * Math.sin(tilt) + zRot * Math.cos(tilt);

        return {
          screenX: centerX + xRot * radius,
          screenY: centerY + yRot * radius,
          z: finalZ,
          active: p.active,
          pulse: p.pulse + rotation * 2,
        };
      });

      transformed.sort((a, b) => a.z - b.z);

      // Draw interconnecting network lines for front-facing points
      ctx.beginPath();
      ctx.strokeStyle = '#9ff5c1';
      ctx.lineWidth = 0.8;
      for (let i = 0; i < transformed.length; i++) {
        if (transformed[i].z < -0.2) continue;
        for (let j = i + 1; j < transformed.length; j++) {
          if (transformed[j].z < -0.2) continue;
          const dx = transformed[i].screenX - transformed[j].screenX;
          const dy = transformed[i].screenY - transformed[j].screenY;
          const dist = Math.sqrt(dx * dx + dy * dy);
          if (dist < 42) {
            ctx.moveTo(transformed[i].screenX, transformed[i].screenY);
            ctx.lineTo(transformed[j].screenX, transformed[j].screenY);
          }
        }
      }
      ctx.stroke();

      // Draw nodes
      transformed.forEach((p) => {
        const opacity = Math.max(0.15, (p.z + 1) / 2);
        const isFront = p.z > 0;

        ctx.save();
        ctx.globalAlpha = opacity;

        if (isFront && p.active) {
          // Pulsing active node
          const pulseSize = 2 + Math.sin(p.pulse) * 1.5;
          ctx.fillStyle = '#0a6c44';
          ctx.beginPath();
          ctx.arc(p.screenX, p.screenY, pulseSize + 2, 0, Math.PI * 2);
          ctx.fill();

          ctx.fillStyle = '#238636';
          ctx.beginPath();
          ctx.arc(p.screenX, p.screenY, 2.5, 0, Math.PI * 2);
          ctx.fill();
        } else {
          ctx.fillStyle = isFront ? '#14532d' : '#9da8a1';
          ctx.beginPath();
          ctx.arc(p.screenX, p.screenY, isFront ? 2 : 1.2, 0, Math.PI * 2);
          ctx.fill();
        }

        ctx.restore();
      });

      // Central core pulse
      ctx.save();
      const corePulse = Math.sin(rotation * 3) * 6;
      const grad = ctx.createRadialGradient(centerX, centerY, 0, centerX, centerY, radius * 0.45 + corePulse);
      grad.addColorStop(0, 'rgba(159, 245, 193, 0.25)');
      grad.addColorStop(0.6, 'rgba(232, 247, 239, 0.12)');
      grad.addColorStop(1, 'rgba(241, 252, 245, 0)');
      ctx.fillStyle = grad;
      ctx.beginPath();
      ctx.arc(centerX, centerY, radius * 0.45 + corePulse, 0, Math.PI * 2);
      ctx.fill();
      ctx.restore();

      animationFrameId = requestAnimationFrame(render);
    };

    render();

    return () => {
      cancelAnimationFrame(animationFrameId);
    };
  }, []);

  return (
    <div className="relative flex items-center justify-center">
      <canvas
        ref={canvasRef}
        style={{ width: '360px', height: '360px' }}
        className="relative z-10"
      />
    </div>
  );
}
