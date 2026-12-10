use colored::*;
use reqwest::blocking::Client;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fs;
use std::path::PathBuf;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SynthConfig {
    pub provider: SynthBackend,
    pub api_key: Option<String>,
    pub model_path: Option<PathBuf>,
    pub model_name: String,
    pub temperature: f32,
    pub max_tokens: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub enum SynthBackend {
    Local,
    Remote,
    RemoteAlt,
    Embedded,
}

impl Default for SynthConfig {
    fn default() -> Self {
        SynthConfig {
            provider: SynthBackend::Local,
            api_key: None,
            model_path: Self::find_lm_studio_models(),
            model_name: "deephat-v1-7b".to_string(),
            temperature: 0.7,
            max_tokens: 2048,
        }
    }
}

impl SynthConfig {
    fn find_lm_studio_models() -> Option<PathBuf> {
        let userprofile = std::env::var("USERPROFILE").unwrap_or_default();
        let user_path = format!("{}\\AppData\\Roaming\\LM Studio\\models", userprofile);

        let lm_studio_paths = vec![
            "C:\\Program Files\\LM Studio",
            "C:\\Users\\Public\\.cache\\lm-studio\\models",
            user_path.as_str(),
        ];

        for path_str in lm_studio_paths {
            let path = PathBuf::from(path_str);
            if path.exists() {
                return Some(path);
            }
        }

        None
    }

    pub fn load_from_file(path: &str) -> Result<Self, String> {
        let content =
            fs::read_to_string(path).map_err(|e| format!("Failed to read config: {}", e))?;

        toml::from_str(&content).map_err(|e| format!("Failed to parse config: {}", e))
    }

    pub fn save_to_file(&self, path: &str) -> Result<(), String> {
        let content = toml::to_string_pretty(self)
            .map_err(|e| format!("Failed to serialize config: {}", e))?;

        fs::write(path, content).map_err(|e| format!("Failed to write config: {}", e))
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExploitRequest {
    pub target_binary: String,
    pub vulnerability_type: String,
    pub architecture: String,
    pub context: Option<String>,
    pub constraints: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExploitResponse {
    pub success: bool,
    pub exploit_code: String,
    pub explanation: String,
    pub confidence: f32,
    pub warnings: Vec<String>,
}

pub struct ExploitSynthesizer {
    config: SynthConfig,
    client: Client,
}

impl ExploitSynthesizer {
    pub fn new(config: SynthConfig) -> Self {
        ExploitSynthesizer {
            config,
            client: Client::builder()
                .timeout(std::time::Duration::from_secs(60))
                .build()
                .unwrap(),
        }
    }

    pub fn with_default() -> Self {
        Self::new(SynthConfig::default())
    }

    pub fn with_remote(api_key: String) -> Self {
        Self::new(SynthConfig {
            provider: SynthBackend::Remote,
            api_key: Some(api_key),
            model_name: "gpt-4".to_string(),
            ..Default::default()
        })
    }

    pub fn with_remote_alt(api_key: String) -> Self {
        Self::new(SynthConfig {
            provider: SynthBackend::RemoteAlt,
            api_key: Some(api_key),
            model_name: "claude-3-5-sonnet-20241022".to_string(),
            ..Default::default()
        })
    }

    pub fn generate_exploit(&self, request: &ExploitRequest) -> Result<ExploitResponse, String> {
        eprintln!(
            "{} Generating exploit using {} provider",
            "[SYNTH]".cyan(),
            format!("{:?}", self.config.provider).yellow()
        );

        match self.config.provider {
            SynthBackend::Local | SynthBackend::Embedded => self.generate_local(request),
            SynthBackend::Remote => self.generate_remote(request),
            SynthBackend::RemoteAlt => self.generate_remote_alt(request),
        }
    }

    fn generate_local(&self, request: &ExploitRequest) -> Result<ExploitResponse, String> {
        eprintln!(
            "{} Local model generation not yet implemented",
            "[WARNING]".yellow()
        );
        eprintln!(
            "{} Model path: {:?}",
            "[INFO]".cyan(),
            self.config.model_path
        );
        eprintln!("{} Model name: {}", "[INFO]".cyan(), self.config.model_name);

        let prompt = self.build_exploit_prompt(request);

        if let Some(_model_path) = &self.config.model_path {
            let url = "http://127.0.0.1:18080/v1/chat/completions";

            let mut payload = HashMap::new();
            payload.insert("model", self.config.model_name.clone());
            payload.insert("temperature", self.config.temperature.to_string());
            payload.insert("max_tokens", self.config.max_tokens.to_string());

            let mut messages = Vec::new();
            let mut system_msg = HashMap::new();
            system_msg.insert("role", "system");
            system_msg.insert("content", "You are an expert exploit developer. Generate working exploit code based on vulnerability analysis.");
            messages.push(system_msg);

            let mut user_msg = HashMap::new();
            user_msg.insert("role", "user");
            user_msg.insert("content", &prompt);
            messages.push(user_msg);

            eprintln!(
                "{} Attempting local model server connection at {}",
                "[CONN]".cyan(),
                url.yellow()
            );

            match self
                .client
                .post(url)
                .json(&serde_json::json!({
                    "model": self.config.model_name,
                    "messages": messages,
                    "temperature": self.config.temperature,
                    "max_tokens": self.config.max_tokens
                }))
                .send()
            {
                Ok(response) => {
                    if response.status().is_success() {
                        if let Ok(json) = response.json::<serde_json::Value>() {
                            if let Some(content) = json["choices"][0]["message"]["content"].as_str()
                            {
                                return Ok(self.parse_backend_response(content));
                            }
                        }
                    }
                    eprintln!(
                        "{} local model server not available, using fallback",
                        "[WARNING]".yellow()
                    );
                }
                Err(_) => {
                    eprintln!(
                        "{} local model server not available, using fallback",
                        "[WARNING]".yellow()
                    );
                }
            }
        }

        Ok(self.generate_fallback_exploit(request))
    }

    fn generate_remote(&self, request: &ExploitRequest) -> Result<ExploitResponse, String> {
        let api_key = self
            .config
            .api_key
            .as_ref()
            .ok_or("Remote API key not configured")?;

        let prompt = self.build_exploit_prompt(request);
        let url = "https://api.openai.com/v1/chat/completions";

        let response = self.client
            .post(url)
            .header("Authorization", format!("Bearer {}", api_key))
            .json(&serde_json::json!({
                "model": self.config.model_name,
                "messages": [
                    {
                        "role": "system",
                        "content": "You are an expert exploit developer. Generate working exploit code based on vulnerability analysis."
                    },
                    {
                        "role": "user",
                        "content": prompt
                    }
                ],
                "temperature": self.config.temperature,
                "max_tokens": self.config.max_tokens
            }))
            .send()
            .map_err(|e| format!("Remote API request failed: {}", e))?;

        if !response.status().is_success() {
            return Err(format!("Remote API error: {}", response.status()));
        }

        let json: serde_json::Value = response
            .json()
            .map_err(|e| format!("Failed to parse Remote response: {}", e))?;

        let content = json["choices"][0]["message"]["content"]
            .as_str()
            .ok_or("No content in Remote response")?;

        Ok(self.parse_backend_response(content))
    }

    fn generate_remote_alt(&self, request: &ExploitRequest) -> Result<ExploitResponse, String> {
        let api_key = self
            .config
            .api_key
            .as_ref()
            .ok_or("RemoteAlt API key not configured")?;

        let prompt = self.build_exploit_prompt(request);
        let url = "https://api.anthropic.com/v1/messages";

        let response = self
            .client
            .post(url)
            .header("x-api-key", api_key)
            .header("anthropic-version", "2023-06-01")
            .json(&serde_json::json!({
                "model": self.config.model_name,
                "max_tokens": self.config.max_tokens,
                "messages": [
                    {
                        "role": "user",
                        "content": prompt
                    }
                ]
            }))
            .send()
            .map_err(|e| format!("RemoteAlt API request failed: {}", e))?;

        if !response.status().is_success() {
            return Err(format!("RemoteAlt API error: {}", response.status()));
        }

        let json: serde_json::Value = response
            .json()
            .map_err(|e| format!("Failed to parse RemoteAlt response: {}", e))?;

        let content = json["content"][0]["text"]
            .as_str()
            .ok_or("No content in RemoteAlt response")?;

        Ok(self.parse_backend_response(content))
    }

    fn build_exploit_prompt(&self, request: &ExploitRequest) -> String {
        let mut prompt = format!(
            "Generate an exploit for the following vulnerability:\n\n\
            Target Binary: {}\n\
            Vulnerability Type: {}\n\
            Architecture: {}\n",
            request.target_binary, request.vulnerability_type, request.architecture
        );

        if let Some(context) = &request.context {
            prompt.push_str(&format!("\nContext:\n{}\n", context));
        }

        if !request.constraints.is_empty() {
            prompt.push_str("\nConstraints:\n");
            for constraint in &request.constraints {
                prompt.push_str(&format!("- {}\n", constraint));
            }
        }

        prompt.push_str(
            "\n\
            Generate TALON DSL code that:\n\
            1. Analyzes the vulnerability\n\
            2. Constructs an appropriate payload\n\
            3. Delivers the exploit\n\
            4. Handles the response\n\n\
            Provide the exploit code, explanation, and any warnings.",
        );

        prompt
    }

    fn parse_backend_response(&self, content: &str) -> ExploitResponse {
        let code_start = content.find("```").unwrap_or(0);
        let code_end = content.rfind("```").unwrap_or(content.len());

        let exploit_code = if code_start < code_end {
            content[code_start..code_end]
                .lines()
                .skip(1)
                .collect::<Vec<_>>()
                .join("\n")
        } else {
            content.to_string()
        };

        ExploitResponse {
            success: true,
            exploit_code,
            explanation: "synthesized exploit".to_string(),
            confidence: 0.8,
            warnings: vec![
                "Test in controlled environment".to_string(),
                "Verify exploit before production use".to_string(),
            ],
        }
    }

    fn generate_fallback_exploit(&self, request: &ExploitRequest) -> ExploitResponse {
        let exploit_code = match request.vulnerability_type.to_lowercase().as_str() {
            "buffer_overflow" | "stack_overflow" => {
                format!(
                    "let pattern = cyclic(1000)\n\
                    let offset = cyclic_find(pattern, leaked_value)\n\
                    let payload = cyclic(offset) + pack64(rop_gadget) + shellcode(arch: \"{}\")\n\
                    interactive(host: target_host, port: target_port)",
                    request.architecture
                )
            }
            "format_string" => {
                "let offset = 6\n\
                let payload = fmtstr_payload(offset: offset, writes: {target_addr: value}, arch: \"x64\")\n\
                interactive(host: target_host, port: target_port)".to_string()
            }
            "rop" | "return_oriented_programming" => {
                format!(
                    "let gadgets = rop_find(\"{}\", pattern: \"pop rdi; ret\")\n\
                    let chain = pack64(gadgets[0]) + pack64(bin_sh) + pack64(system)\n\
                    interactive(host: target_host, port: target_port)",
                    request.target_binary
                )
            }
            _ => {
                "let shellcode_bytes = shellcode(arch: \"x64\", payload: \"execve\")\n\
                interactive(host: target_host, port: target_port)".to_string()
            }
        };

        ExploitResponse {
            success: true,
            exploit_code,
            explanation: format!(
                "Template exploit for {} vulnerability on {}",
                request.vulnerability_type, request.architecture
            ),
            confidence: 0.6,
            warnings: vec![
                "This is a template - customize for your target".to_string(),
                "Analyze binary with disasm() first".to_string(),
                "Use cyclic patterns to find exact offset".to_string(),
            ],
        }
    }

    pub fn save_config(&self, path: &str) -> Result<(), String> {
        self.config.save_to_file(path)
    }

    pub fn load_config(path: &str) -> Result<Self, String> {
        let config = SynthConfig::load_from_file(path)?;
        Ok(Self::new(config))
    }
}

pub fn synthesize_exploit(
    binary: &str,
    vuln_type: &str,
    arch: &str,
    config: Option<SynthConfig>,
) -> Result<ExploitResponse, String> {
    let generator = if let Some(cfg) = config {
        ExploitSynthesizer::new(cfg)
    } else {
        ExploitSynthesizer::with_default()
    };

    let request = ExploitRequest {
        target_binary: binary.to_string(),
        vulnerability_type: vuln_type.to_string(),
        architecture: arch.to_string(),
        context: None,
        constraints: vec![],
    };

    generator.generate_exploit(&request)
}
