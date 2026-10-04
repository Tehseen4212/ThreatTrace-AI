/**
 * ThreatTrace AI - Graph Auto-Layout Utilities
 * Positions graph nodes in an intuitive hierarchical / radial layout:
 * Center/Top: CTI Report
 * Level 1: Threat Actors, Vulnerabilities, Targets
 * Level 2: Evidence Excerpts
 * Level 3: MITRE ATT&CK Techniques
 * Level 4: Linked Malware & Tools
 */

export function autoLayoutGraph(nodes, edges, rootId = null) {
  if (!nodes || nodes.length === 0) return [];

  // Group nodes by type
  const reportNodes = [];
  const actorNodes = [];
  const evidenceNodes = [];
  const techNodes = [];
  const malwareNodes = [];
  const otherNodes = [];

  nodes.forEach((n) => {
    const type = n.type || n.data?.type;
    if (type === 'CTIReport' || n.id === rootId) {
      reportNodes.push(n);
    } else if (type === 'ThreatActor') {
      actorNodes.push(n);
    } else if (type === 'Evidence') {
      evidenceNodes.push(n);
    } else if (type === 'Technique') {
      techNodes.push(n);
    } else if (type === 'Malware' || type === 'Tool') {
      malwareNodes.push(n);
    } else {
      otherNodes.push(n);
    }
  });

  const positionedNodes = [];
  const centerX = 500;
  const centerY = 350;

  // 1. Position Report Node(s) in the Center Top
  reportNodes.forEach((node, idx) => {
    positionedNodes.push({
      ...node,
      position: {
        x: centerX + (idx - (reportNodes.length - 1) / 2) * 320,
        y: 80,
      },
    });
  });

  // 2. Position Threat Actors (Left Wing)
  actorNodes.forEach((node, idx) => {
    const spacing = 180;
    const startY = 160;
    positionedNodes.push({
      ...node,
      position: {
        x: 100,
        y: startY + idx * spacing,
      },
    });
  });

  // 3. Position Vulnerabilities / Other (Right Wing)
  otherNodes.forEach((node, idx) => {
    const spacing = 140;
    const startY = 160;
    positionedNodes.push({
      ...node,
      position: {
        x: 900,
        y: startY + idx * spacing,
      },
    });
  });

  // 4. Position Evidence Nodes (Middle Tier)
  const evCols = Math.min(Math.ceil(evidenceNodes.length / 2), 4) || 1;
  const evSpacingX = 260;
  const evSpacingY = 160;

  evidenceNodes.forEach((node, idx) => {
    const col = idx % evCols;
    const row = Math.floor(idx / evCols);
    const startX = centerX - ((evCols - 1) * evSpacingX) / 2;
    positionedNodes.push({
      ...node,
      position: {
        x: startX + col * evSpacingX,
        y: 280 + row * evSpacingY,
      },
    });
  });

  // 5. Position Techniques (Bottom Tier)
  const techCols = Math.min(Math.max(techNodes.length, 1), 4);
  const techSpacingX = 280;
  const techSpacingY = 140;
  const techBaseY = 280 + (Math.ceil(evidenceNodes.length / evCols) || 1) * evSpacingY + 80;

  techNodes.forEach((node, idx) => {
    const col = idx % techCols;
    const row = Math.floor(idx / techCols);
    const startX = centerX - ((techCols - 1) * techSpacingX) / 2;
    positionedNodes.push({
      ...node,
      position: {
        x: startX + col * techSpacingX,
        y: techBaseY + row * techSpacingY,
      },
    });
  });

  // 6. Position Linked Malware (Far Bottom)
  const malBaseY = techBaseY + (Math.ceil(techNodes.length / techCols) || 1) * techSpacingY + 80;
  malwareNodes.forEach((node, idx) => {
    positionedNodes.push({
      ...node,
      position: {
        x: centerX + (idx - (malwareNodes.length - 1) / 2) * 220,
        y: malBaseY,
      },
    });
  });

  return positionedNodes;
}
