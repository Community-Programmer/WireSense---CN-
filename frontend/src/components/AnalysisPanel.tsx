import { useState } from 'react';
import { Play, Settings, AlertCircle, CheckCircle2, Sparkles } from 'lucide-react';
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from './ui/card';
import { Button } from './ui/button';
import { Input } from './ui/input';
import { Label } from './ui/label';
import { Alert, AlertDescription } from './ui/alert';
import { Badge } from './ui/badge';
import apiService from '../services/api';
import type { AnalysisRequest, AnalysisResponse } from '../services/api';

interface AnalysisPanelProps {
  filename: string | null;
  onAnalysisComplete: (results: AnalysisResponse) => void;
}

export default function AnalysisPanel({ filename, onAnalysisComplete }: AnalysisPanelProps) {
  const [enableAI, setEnableAI] = useState(false);
  const [maxPackets, setMaxPackets] = useState<string>('');
  const [groqApiKey, setGroqApiKey] = useState('');
  const [analyzing, setAnalyzing] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const handleStartAnalysis = async () => {
    if (!filename) {
      setError('Please upload a file first');
      return;
    }

    if (enableAI && !groqApiKey) {
      setError('Please enter your Groq API key or disable AI analysis');
      return;
    }

    setAnalyzing(true);
    setError(null);

    try {
      const request: AnalysisRequest = {
        filename,
        enable_ai: enableAI,
        max_packets: maxPackets ? parseInt(maxPackets) : null,
        groq_api_key: enableAI ? groqApiKey : undefined,
      };

      const response = await apiService.startAnalysis(request);
      
      if (response.success) {
        onAnalysisComplete(response);
      } else {
        setError(response.message || 'Analysis failed');
      }
    } catch (err) {
      setError('Failed to start analysis. Check backend connection.');
    } finally {
      setAnalyzing(false);
    }
  };

  return (
    <Card className="w-full max-w-2xl mx-auto">
      <CardHeader>
        <div className="flex items-center gap-2">
          <Settings className="w-5 h-5 text-primary" />
          <CardTitle>Analysis Configuration</CardTitle>
        </div>
        <CardDescription>
          Configure your network traffic analysis settings
        </CardDescription>
      </CardHeader>

      <CardContent className="space-y-6">
        {filename && (
          <Alert className="border-green-200 bg-green-50">
            <CheckCircle2 className="h-4 w-4 text-green-600" />
            <AlertDescription className="text-green-900">
              <div className="flex items-center justify-between">
                <span className="font-medium">File Ready: {filename}</span>
                <Badge variant="secondary">Ready</Badge>
              </div>
            </AlertDescription>
          </Alert>
        )}

        <div className="space-y-4">
          {/* AI Analysis Toggle */}
          <div className="flex items-start space-x-3 p-4 rounded-lg border bg-card">
            <input
              type="checkbox"
              id="enable-ai"
              checked={enableAI}
              onChange={(e) => setEnableAI(e.target.checked)}
              className="mt-1 h-4 w-4 rounded border-gray-300"
            />
            <div className="flex-1">
              <Label htmlFor="enable-ai" className="cursor-pointer flex items-center gap-2">
                <Sparkles className="w-4 h-4 text-primary" />
                <span className="font-medium">Enable AI-Powered Analysis</span>
                <Badge variant="outline" className="ml-2">Recommended</Badge>
              </Label>
              <p className="text-sm text-muted-foreground mt-1">
                Use Groq AI (Llama 3.3 70B) for intelligent insights and security recommendations
              </p>
            </div>
          </div>

          {/* Groq API Key */}
          {enableAI && (
            <div className="space-y-2">
              <Label htmlFor="groq-key">Groq API Key</Label>
              <Input
                type="password"
                id="groq-key"
                value={groqApiKey}
                onChange={(e) => setGroqApiKey(e.target.value)}
                placeholder="Enter your Groq API key"
              />
              <p className="text-xs text-muted-foreground">
                Get a free API key at{' '}
                <a
                  href="https://console.groq.com"
                  target="_blank"
                  rel="noopener noreferrer"
                  className="text-primary hover:underline"
                >
                  console.groq.com
                </a>
              </p>
            </div>
          )}

          {/* Max Packets */}
          <div className="space-y-2">
            <Label htmlFor="max-packets">Maximum Packets (Optional)</Label>
            <Input
              type="number"
              id="max-packets"
              value={maxPackets}
              onChange={(e) => setMaxPackets(e.target.value)}
              placeholder="Leave empty to analyze all packets"
            />
            <p className="text-xs text-muted-foreground">
              Limit analysis to first N packets for faster processing
            </p>
          </div>
        </div>

        {/* Error Display */}
        {error && (
          <Alert variant="destructive">
            <AlertCircle className="h-4 w-4" />
            <AlertDescription>{error}</AlertDescription>
          </Alert>
        )}

        {/* Start Button */}
        <Button
          onClick={handleStartAnalysis}
          disabled={!filename || analyzing}
          className="w-full"
          size="lg"
        >
          {analyzing ? (
            <>
              <div className="animate-spin rounded-full h-4 w-4 border-b-2 border-white mr-2" />
              Analyzing Network Traffic...
            </>
          ) : (
            <>
              <Play className="w-4 h-4 mr-2" />
              Start Analysis
            </>
          )}
        </Button>
      </CardContent>
    </Card>
  );
}
