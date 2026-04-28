export enum RiskLevel {
  Safe = 'Safe',
  Medium = 'Medium',
  Dangerous = 'Dangerous',
}

export interface VerificationSource {
  name: string;
  is_phishing: boolean;
  confidence?: number;
  verified?: boolean;
  threats?: string[];
}

export interface AnalysisResult {
  classification: RiskLevel;
  severity: 'Low' | 'Medium' | 'High';
  confidence: number;
  explanation: string;
  recommendation: string;
  recommendations: string[];
  timestamp: string;
  input: string;
  inputType: 'URL' | 'Text';
  features?: Record<string, any>;
  sources_checked?: number;
  sources_flagged?: number;
  verificationSources?: VerificationSource[];
  detectedLanguage?: string;
}

export interface HistoryItem extends AnalysisResult {
  id: number;
}

export interface Packet {
  id: number;
  timestamp: string;
  source: string;
  destination: string;
  protocol: string;
  size: number;
  status: 'Normal' | 'Suspicious' | 'Blocked';
}

export interface StatData {
  name: string;
  value: number;
}
