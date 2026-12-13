export function synthesizeAttackFeatures(attackType: string): Record<string, number> {
  const key = attackType.toLowerCase();
  if (key === 'benign') {
    return {
      'Flow Duration': 350 + Math.random() * 650,
      'Total Fwd Packets': 5 + Math.floor(Math.random() * 12),
      'Bwd Packet Length Std': 20 + Math.random() * 90,
      'Flow IAT Mean': 6 + Math.random() * 10,
      'SYN Flag Count': 1,
      'PSH Flag Count': 1,
      'Flow Packets/s': 15 + Math.random() * 60,
      'Packet Length Variance': 4000 + Math.random() * 10000,
      'Average Packet Size': 180 + Math.random() * 320,
    };
  }
  if (key === 'portscan') {
    return {
      'Flow Duration': 10 + Math.random() * 90,
      'Total Fwd Packets': 2 + Math.floor(Math.random() * 3),
      'Bwd Packet Length Std': 180 + Math.random() * 160,
      'Flow IAT Mean': 0.02 + Math.random() * 0.15,
      'SYN Flag Count': 2 + Math.floor(Math.random() * 3),
      'PSH Flag Count': 0,
      'Flow Packets/s': 800 + Math.random() * 2400,
      'Packet Length Variance': 48000 + Math.random() * 32000,
      'Average Packet Size': 64 + Math.random() * 40,
    };
  }
  if (key === 'dos' || key === 'ddos') {
    return {
      'Flow Duration': 40 + Math.random() * 180,
      'Total Fwd Packets': 35 + Math.floor(Math.random() * 60),
      'Bwd Packet Length Std': 460 + Math.random() * 320,
      'Flow IAT Mean': 0.01 + Math.random() * 0.09,
      'SYN Flag Count': 6 + Math.floor(Math.random() * 10),
      'PSH Flag Count': 2,
      'Flow Packets/s': 2400 + Math.random() * 6500,
      'Packet Length Variance': 310000 + Math.random() * 220000,
      'Average Packet Size': 520 + Math.random() * 400,
    };
  }
  if (key === 'bruteforce') {
    return {
      'Flow Duration': 120 + Math.random() * 260,
      'Total Fwd Packets': 18 + Math.floor(Math.random() * 28),
      'Bwd Packet Length Std': 260 + Math.random() * 210,
      'Flow IAT Mean': 0.25 + Math.random() * 0.8,
      'SYN Flag Count': 2,
      'PSH Flag Count': 5 + Math.floor(Math.random() * 7),
      'Flow Packets/s': 260 + Math.random() * 450,
      'Packet Length Variance': 140000 + Math.random() * 120000,
      'Average Packet Size': 240 + Math.random() * 180,
    };
  }
  if (key === 'pingofdeath') {
    return {
      'Flow Duration': 25 + Math.random() * 90,
      'Total Fwd Packets': 14 + Math.floor(Math.random() * 22),
      'Bwd Packet Length Std': 680 + Math.random() * 260,
      'Flow IAT Mean': 0.04 + Math.random() * 0.2,
      'SYN Flag Count': 0,
      'PSH Flag Count': 0,
      'Flow Packets/s': 1200 + Math.random() * 3000,
      'Packet Length Variance': 580000 + Math.random() * 240000,
      'Average Packet Size': 1520 + Math.random() * 450,
    };
  }
  if (key === 'zeroday' || key === 'anomaly') {
    return {
      'Flow Duration': 2450 + Math.random() * 800,
      'Total Fwd Packets': 38 + Math.floor(Math.random() * 14),
      'Bwd Packet Length Std': 195 + Math.random() * 45,
      'Flow IAT Mean': 34 + Math.random() * 12,
      'SYN Flag Count': 0,
      'PSH Flag Count': 1,
      'Flow Packets/s': 18 + Math.random() * 20,
      'Packet Length Variance': 92000 + Math.random() * 35000,
      'Average Packet Size': 420 + Math.random() * 180,
    };
  }
  return {
    'Flow Duration': 95 + Math.random() * 240,
    'Total Fwd Packets': 22 + Math.floor(Math.random() * 30),
    'Bwd Packet Length Std': 840 + Math.random() * 260,
    'Flow IAT Mean': 0.12 + Math.random() * 0.6,
    'SYN Flag Count': 2,
    'PSH Flag Count': 4,
    'Flow Packets/s': 480 + Math.random() * 900,
    'Packet Length Variance': 560000 + Math.random() * 280000,
    'Average Packet Size': 610 + Math.random() * 320,
  };
}
