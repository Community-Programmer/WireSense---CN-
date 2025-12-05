"""
Module 9: GenAI Engine
Uses LangChain and LLMs to provide intelligent analysis and explanations
"""
from typing import Dict, List, Optional
import os
import json
import logging
from langchain_groq import ChatGroq
from langchain_core.prompts import ChatPromptTemplate, SystemMessagePromptTemplate, HumanMessagePromptTemplate
from langchain_core.messages import AIMessage, HumanMessage, SystemMessage

logger = logging.getLogger(__name__)


class AIEngine:
    """AI-powered network analysis engine using LangChain with Groq"""
    
    def __init__(self, api_key: Optional[str] = None, model: str = "llama-3.3-70b-versatile"):
        """
        Initialize AI Engine with Groq
        
        Args:
            api_key: Groq API key (or set GROQ_API_KEY env variable)
            model: Model to use (llama-3.3-70b-versatile, mixtral-8x7b-32768, etc.)
        """
        self.api_key = api_key or os.getenv('GROQ_API_KEY')
        self.model = model
        
        if not self.api_key:
            logger.warning("No Groq API key provided. AI features will be limited.")
            self.llm = None
        else:
            self.llm = ChatGroq(
                api_key=self.api_key,
                model=self.model,
                temperature=0.7,
            )
        
        self.conversation_history = []
        
    def generate_executive_summary(self, analysis_results: Dict) -> str:
        """Generate high-level executive summary of network analysis"""
        if not self.llm:
            return self._fallback_executive_summary(analysis_results)
        
        try:
            # Prepare context
            context = self._prepare_analysis_context(analysis_results)
            
            prompt = ChatPromptTemplate.from_messages([
                SystemMessage(content="""You are an expert network security analyst and engineer. 
                Your job is to explain complex network issues in simple, clear language that non-technical 
                executives can understand. Focus on business impact and actionable insights."""),
                HumanMessage(content=f"""Based on the following network traffic analysis, 
                provide a clear executive summary (3-5 paragraphs) covering:
                1. Overall network health status
                2. Critical issues found
                3. Security concerns
                4. Performance problems
                5. Recommended actions
                
                Analysis Data:
                {context}
                """)
            ])
            
            response = self.llm.invoke(prompt.format_messages())
            return response.content
            
        except Exception as e:
            logger.error(f"Error generating executive summary: {e}")
            return self._fallback_executive_summary(analysis_results)
    
    def explain_issue(self, issue: Dict, context: Dict) -> Dict:
        """Explain a specific network issue in detail"""
        if not self.llm:
            return self._fallback_explanation(issue)
        
        try:
            issue_type = issue.get('type', 'unknown')
            severity = issue.get('severity', 'unknown')
            
            prompt = ChatPromptTemplate.from_messages([
                SystemMessage(content="""You are a network troubleshooting expert. 
                Explain network issues clearly with root cause analysis and practical solutions."""),
                HumanMessage(content=f"""Explain this network issue:
                
                Issue Type: {issue_type}
                Severity: {severity}
                Details: {json.dumps(issue, indent=2)}
                
                Provide:
                1. What this issue means
                2. Likely root causes
                3. Impact on network/application performance
                4. Step-by-step troubleshooting guide
                5. Prevention strategies
                """)
            ])
            
            response = self.llm.invoke(prompt.format_messages())
            
            return {
                'issue': issue,
                'explanation': response.content,
                'severity': severity,
            }
            
        except Exception as e:
            logger.error(f"Error explaining issue: {e}")
            return self._fallback_explanation(issue)
    
    def suggest_optimizations(self, analysis_results: Dict) -> List[str]:
        """Suggest network optimizations based on analysis"""
        if not self.llm:
            return self._fallback_optimizations(analysis_results)
        
        try:
            context = self._prepare_analysis_context(analysis_results)
            
            prompt = ChatPromptTemplate.from_messages([
                SystemMessage(content="""You are a network optimization expert. 
                Provide practical, actionable recommendations to improve network performance and security."""),
                HumanMessage(content=f"""Based on this network analysis, provide 5-10 specific, 
                actionable optimization recommendations. Prioritize by impact.
                
                Analysis Data:
                {context}
                
                Format each recommendation as:
                - [Priority: High/Medium/Low] Recommendation title: Brief explanation
                """)
            ])
            
            response = self.llm.invoke(prompt.format_messages())
            
            # Parse recommendations
            recommendations = [line.strip() for line in response.content.split('\n') 
                             if line.strip() and line.strip().startswith('-')]
            
            return recommendations
            
        except Exception as e:
            logger.error(f"Error generating optimizations: {e}")
            return self._fallback_optimizations(analysis_results)
    
    def chat_query(self, question: str, analysis_results: Dict) -> str:
        """Answer user questions about the network analysis"""
        if not self.llm:
            return "AI chat is not available. Please configure a Groq API key."
        
        try:
            context = self._prepare_analysis_context(analysis_results)
            
            # Add to conversation history
            self.conversation_history.append(HumanMessage(content=question))
            
            messages = [
                SystemMessage(content=f"""You are an expert network analyst assistant. 
                Answer questions about the network traffic analysis clearly and accurately.
                Use the provided analysis data to support your answers.
                
                Analysis Data:
                {context}
                """)
            ] + self.conversation_history
            
            response = self.llm.invoke(messages)
            
            # Add response to history
            self.conversation_history.append(AIMessage(content=response.content))
            
            # Keep conversation history manageable
            if len(self.conversation_history) > 20:
                self.conversation_history = self.conversation_history[-20:]
            
            return response.content
            
        except Exception as e:
            logger.error(f"Error processing chat query: {e}")
            return f"Error processing your question: {str(e)}"
    
    def _prepare_analysis_context(self, analysis_results: Dict) -> str:
        """Prepare analysis data for LLM context"""
        # Create a simplified summary of key findings
        context_parts = []
        
        # Protocol summary
        if 'protocol' in analysis_results:
            protocol_data = analysis_results['protocol'].get('protocol_summary', {})
            context_parts.append(f"Protocol Distribution: {json.dumps(protocol_data.get('protocol_percentages', {}))}")
        
        # TCP issues
        if 'tcp' in analysis_results:
            tcp_data = analysis_results['tcp']
            context_parts.append(f"TCP Summary: {json.dumps(tcp_data.get('summary', {}))}")
            context_parts.append(f"Critical TCP Issues: {tcp_data.get('critical_issues', 0)}")
        
        # DNS issues
        if 'dns' in analysis_results:
            dns_data = analysis_results['dns'].get('summary', {})
            context_parts.append(f"DNS Summary: {json.dumps(dns_data)}")
        
        # HTTP security
        if 'http' in analysis_results:
            http_sec = analysis_results['http'].get('security_issues', {})
            context_parts.append(f"HTTP Security: {json.dumps(http_sec.get('credentials_found', 0))} credentials exposed")
        
        # TLS security
        if 'tls' in analysis_results:
            tls_summary = analysis_results['tls'].get('summary', {})
            context_parts.append(f"TLS Summary: {json.dumps(tls_summary)}")
        
        # Anomalies
        if 'anomalies' in analysis_results:
            anomaly_summary = analysis_results['anomalies'].get('by_severity', {})
            context_parts.append(f"Anomalies by Severity: {json.dumps(anomaly_summary)}")
        
        return '\n'.join(context_parts)
    
    def _fallback_executive_summary(self, analysis_results: Dict) -> str:
        """Generate basic summary without AI"""
        summary_parts = ["Network Traffic Analysis Summary\n"]
        
        if 'protocol' in analysis_results:
            total = analysis_results['protocol'].get('protocol_summary', {}).get('total_packets', 0)
            summary_parts.append(f"Total packets analyzed: {total:,}")
        
        if 'anomalies' in analysis_results:
            anomaly_count = analysis_results['anomalies'].get('total_anomalies', 0)
            summary_parts.append(f"Total anomalies detected: {anomaly_count}")
        
        return '\n'.join(summary_parts)
    
    def _fallback_explanation(self, issue: Dict) -> Dict:
        """Generate basic explanation without AI"""
        return {
            'issue': issue,
            'explanation': f"Issue of type '{issue.get('type')}' detected. {issue.get('description', '')}",
            'severity': issue.get('severity', 'unknown'),
        }
    
    def _fallback_optimizations(self, analysis_results: Dict) -> List[str]:
        """Generate basic optimizations without AI"""
        recommendations = []
        
        if 'tcp' in analysis_results:
            if analysis_results['tcp'].get('summary', {}).get('total_retransmissions', 0) > 0:
                recommendations.append("- [High] Reduce TCP retransmissions by checking network quality")
        
        if 'http' in analysis_results:
            if analysis_results['http'].get('security_issues', {}).get('credentials_found', 0) > 0:
                recommendations.append("- [Critical] Switch from HTTP to HTTPS for all traffic")
        
        return recommendations or ["No specific optimizations identified"]
