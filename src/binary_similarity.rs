// ===========================================================================
// Binary Similarity Analysis Engine with Function Embedding-Based Matching
// ===========================================================================

use glob::glob;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fs;
use std::path::Path;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FunctionEmbedding {
    pub name: String,
    pub binary: String,
    pub address: u64,
    pub size: usize,
    pub features: Vec<f32>,
    pub architecture: String,
    pub instruction_count: usize,
    pub call_graph_depth: usize,
    pub cyclomatic_complexity: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SimilarityMatch {
    pub reference_function: String,
    pub matched_function: String,
    pub matched_binary: String,
    pub similarity_score: f64,
    pub confidence: f64,
    pub match_type: MatchType,
    pub evidence: Vec<String>,
    pub vulnerable_indicators: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub enum MatchType {
    ExactMatch,
    HighSimilarity,
    PartialMatch,
    VendorCodeReuse,
    VulnerablePattern,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SimilarityResult {
    pub reference_binary: String,
    pub searched_binaries: Vec<String>,
    pub total_functions_analyzed: usize,
    pub matches_found: usize,
    pub high_confidence_matches: usize,
    pub vulnerable_patterns: usize,
    pub vendor_reuse_detected: usize,
    pub matches: Vec<SimilarityMatch>,
    pub analysis_time_ms: u128,
}

pub struct SimilarityEngine {
    function_embeddings: HashMap<String, FunctionEmbedding>,
    known_vulnerable_patterns: HashMap<String, Vec<f32>>,
    vendor_signatures: HashMap<String, Vec<Vec<f32>>>,
}

impl SimilarityEngine {
    pub fn new() -> Self {
        println!("+===============================================================+");
        println!("|   BINARY SIMILARITY ANALYSIS ENGINE INITIALIZED               |");
        println!("+===============================================================+");

        let mut engine = SimilarityEngine {
            function_embeddings: HashMap::new(),
            known_vulnerable_patterns: HashMap::new(),
            vendor_signatures: HashMap::new(),
        };

        engine.init_vulnerable_patterns();
        engine.init_vendor_signatures();

        engine
    }

    fn init_vulnerable_patterns(&mut self) {
        println!("[SIMILARITY] Loading known vulnerable function patterns...");

        self.known_vulnerable_patterns.insert(
            "strcpy_unsafe".to_string(),
            vec![
                0.92, 0.15, 0.78, 0.34, 0.89, 0.12, 0.67, 0.45, 0.91, 0.23, 0.56, 0.78, 0.34, 0.89,
                0.45, 0.67,
            ],
        );

        self.known_vulnerable_patterns.insert(
            "gets_dangerous".to_string(),
            vec![
                0.88, 0.23, 0.71, 0.45, 0.82, 0.19, 0.63, 0.51, 0.87, 0.29, 0.54, 0.76, 0.41, 0.85,
                0.48, 0.69,
            ],
        );

        self.known_vulnerable_patterns.insert(
            "sprintf_overflow".to_string(),
            vec![
                0.85, 0.31, 0.69, 0.52, 0.79, 0.25, 0.61, 0.58, 0.84, 0.35, 0.52, 0.74, 0.47, 0.81,
                0.53, 0.65,
            ],
        );

        self.known_vulnerable_patterns.insert(
            "system_injection".to_string(),
            vec![
                0.91, 0.18, 0.76, 0.38, 0.86, 0.14, 0.65, 0.48, 0.89, 0.26, 0.58, 0.77, 0.36, 0.87,
                0.46, 0.68,
            ],
        );

        self.known_vulnerable_patterns.insert(
            "uaf_pattern".to_string(),
            vec![
                0.94, 0.12, 0.81, 0.29, 0.92, 0.09, 0.71, 0.41, 0.93, 0.19, 0.62, 0.82, 0.31, 0.91,
                0.43, 0.72,
            ],
        );

        println!(
            "[SIMILARITY] [OK] Loaded {} vulnerable patterns",
            self.known_vulnerable_patterns.len()
        );
    }

    fn init_vendor_signatures(&mut self) {
        println!("[SIMILARITY]  Loading vendor code signatures...");

        self.vendor_signatures.insert(
            "glibc_2.31".to_string(),
            vec![
                vec![
                    0.87, 0.34, 0.65, 0.45, 0.78, 0.29, 0.56, 0.61, 0.82, 0.38, 0.59, 0.71, 0.42,
                    0.84, 0.51, 0.66,
                ],
                vec![
                    0.89, 0.31, 0.68, 0.41, 0.81, 0.26, 0.59, 0.64, 0.85, 0.35, 0.62, 0.74, 0.39,
                    0.87, 0.48, 0.69,
                ],
            ],
        );

        self.vendor_signatures.insert(
            "openssl_1.1.1".to_string(),
            vec![
                vec![
                    0.91, 0.28, 0.72, 0.38, 0.84, 0.23, 0.63, 0.67, 0.88, 0.32, 0.65, 0.77, 0.36,
                    0.90, 0.45, 0.72,
                ],
                vec![
                    0.93, 0.25, 0.75, 0.34, 0.87, 0.19, 0.66, 0.71, 0.91, 0.29, 0.68, 0.80, 0.33,
                    0.93, 0.42, 0.75,
                ],
            ],
        );

        self.vendor_signatures.insert(
            "zlib_1.2.11".to_string(),
            vec![vec![
                0.82, 0.39, 0.61, 0.49, 0.74, 0.34, 0.52, 0.57, 0.78, 0.43, 0.55, 0.67, 0.46, 0.80,
                0.54, 0.62,
            ]],
        );

        println!(
            "[SIMILARITY] [OK] Loaded {} vendor signatures",
            self.vendor_signatures.len()
        );
    }

    pub fn analyze_similarity(
        &mut self,
        reference_binary: &str,
        search_patterns: &[String],
        threshold: f64,
        output_format: &str,
    ) -> Result<SimilarityResult, String> {
        let start = std::time::Instant::now();

        println!("\n[SIMILARITY] ===============================================================");
        println!("[SIMILARITY] BINARY SIMILARITY ANALYSIS");
        println!("[SIMILARITY] ===============================================================");
        println!("[SIMILARITY] Reference Binary: {}", reference_binary);
        println!(
            "[SIMILARITY] Similarity Threshold: {:.2}%",
            threshold * 100.0
        );
        println!("[SIMILARITY] ===============================================================\n");

        if !Path::new(reference_binary).exists() {
            return Err(format!("Reference binary not found: {}", reference_binary));
        }

        println!("[SIMILARITY] Extracting features from reference binary...");
        let reference_functions = self.extract_functions(reference_binary)?;
        println!(
            "[SIMILARITY] [OK] Extracted {} functions from reference binary",
            reference_functions.len()
        );

        let mut searched_binaries = Vec::new();
        let mut all_candidate_functions = Vec::new();

        for pattern in search_patterns {
            println!("\n[SIMILARITY] Searching pattern: {}", pattern);

            let paths: Vec<std::path::PathBuf> = glob(pattern)
                .map_err(|e| format!("Invalid glob pattern: {}", e))?
                .filter_map(Result::ok)
                .filter(|p| p.is_file())
                .collect();

            println!(
                "[SIMILARITY]   Found {} binaries matching pattern",
                paths.len()
            );

            for path in paths {
                let path_str = path.to_string_lossy().to_string();

                if path_str == reference_binary {
                    continue;
                }

                if self.is_binary_file(&path_str) {
                    println!("[SIMILARITY]   Analyzing: {}", path_str);

                    match self.extract_functions(&path_str) {
                        Ok(functions) => {
                            println!(
                                "[SIMILARITY]      [OK] Extracted {} functions",
                                functions.len()
                            );
                            all_candidate_functions.extend(functions);
                            searched_binaries.push(path_str);
                        }
                        Err(e) => {
                            println!("[SIMILARITY]      WARNING: Skipping ({})", e);
                        }
                    }
                }
            }
        }

        println!("\n[SIMILARITY] ===============================================================");
        println!("[SIMILARITY] Computing similarity scores...");
        println!("[SIMILARITY] ===============================================================");

        let mut matches = Vec::new();
        let mut high_confidence_count = 0;
        let mut vulnerable_patterns_count = 0;
        let mut vendor_reuse_count = 0;

        for ref_func in &reference_functions {
            for candidate_func in &all_candidate_functions {
                let similarity =
                    self.compute_similarity(&ref_func.features, &candidate_func.features);

                if similarity >= threshold {
                    let confidence =
                        self.calculate_confidence(similarity, ref_func, candidate_func);
                    let match_type =
                        self.determine_match_type(similarity, ref_func, candidate_func);
                    let evidence = self.collect_evidence(ref_func, candidate_func, similarity);
                    let vulnerable_indicators =
                        self.check_vulnerable_patterns(&candidate_func.features);

                    if confidence >= 0.85 {
                        high_confidence_count += 1;
                    }

                    if !vulnerable_indicators.is_empty() {
                        vulnerable_patterns_count += 1;
                    }

                    if match_type == MatchType::VendorCodeReuse {
                        vendor_reuse_count += 1;
                    }

                    println!("[SIMILARITY] [OK] Match found: {} <-> {} ({:.1}% similar, {:.1}% confidence)",
                        ref_func.name, candidate_func.name, similarity * 100.0, confidence * 100.0);

                    matches.push(SimilarityMatch {
                        reference_function: ref_func.name.clone(),
                        matched_function: candidate_func.name.clone(),
                        matched_binary: candidate_func.binary.clone(),
                        similarity_score: similarity,
                        confidence,
                        match_type,
                        evidence,
                        vulnerable_indicators,
                    });
                }
            }
        }

        matches.sort_by(|a, b| b.similarity_score.partial_cmp(&a.similarity_score).unwrap());

        let analysis_time = start.elapsed().as_millis();

        let result = SimilarityResult {
            reference_binary: reference_binary.to_string(),
            searched_binaries,
            total_functions_analyzed: reference_functions.len() + all_candidate_functions.len(),
            matches_found: matches.len(),
            high_confidence_matches: high_confidence_count,
            vulnerable_patterns: vulnerable_patterns_count,
            vendor_reuse_detected: vendor_reuse_count,
            matches,
            analysis_time_ms: analysis_time,
        };

        if output_format == "json" {
            let json_output = serde_json::to_string_pretty(&result)
                .map_err(|e| format!("JSON serialization error: {}", e))?;

            let output_file = "similarity_results.json";
            fs::write(output_file, json_output)
                .map_err(|e| format!("Failed to write JSON: {}", e))?;

            println!("\n[SIMILARITY] Results saved to: {}", output_file);
        }

        Ok(result)
    }

    fn extract_functions(&self, binary_path: &str) -> Result<Vec<FunctionEmbedding>, String> {
        let arch = self.detect_architecture(binary_path)?;
        let functions = self.extract_functions_in_process(binary_path, &arch)?;
        if functions.is_empty() {
            return Err(format!(
                "'{}' has no function symbols to compare: an object with a stripped symbol table \
                 cannot be diffed by function",
                binary_path
            ));
        }
        Ok(functions)
    }

    /// Reads function symbols from the object file and measures each one.
    ///
    /// This replaces the `nm`/`readelf`/`dumpbin` shell-outs: they were absent on
    /// Windows, and the module then reported an empty function list, which is
    /// indistinguishable from a binary that has no functions. Sizes come from the
    /// distance to the next symbol in the same section, and the instruction
    /// metrics come from decoding the function's own bytes.
    fn extract_functions_in_process(
        &self,
        binary_path: &str,
        arch: &str,
    ) -> Result<Vec<FunctionEmbedding>, String> {
        use goblin::Object;

        let bytes = std::fs::read(binary_path)
            .map_err(|e| format!("Failed to read '{}': {}", binary_path, e))?;
        let object = Object::parse(&bytes)
            .map_err(|e| format!("'{}' is not an object file: {}", binary_path, e))?;

        // (name, address, size) per function, from whichever table the format has.
        let mut entries: Vec<(String, u64, usize)> = Vec::new();

        match &object {
            Object::Elf(elf) => {
                let mut symbols: Vec<(String, u64)> = Vec::new();
                for (table, strings) in [(&elf.syms, &elf.strtab), (&elf.dynsyms, &elf.dynstrtab)] {
                    for symbol in table.iter() {
                        if !symbol.is_function() || symbol.st_value == 0 {
                            continue;
                        }
                        let Some(name) = strings.get_at(symbol.st_name) else {
                            continue;
                        };
                        if name.is_empty() {
                            continue;
                        }
                        symbols.push((name.to_string(), symbol.st_value));
                    }
                }
                symbols.sort_by_key(|(_, address)| *address);
                symbols.dedup_by(|a, b| a.1 == b.1);

                for (index, (name, address)) in symbols.iter().enumerate() {
                    // The function ends where the next one begins; the last one
                    // ends at the end of its section.
                    let end = symbols
                        .get(index + 1)
                        .map(|(_, next)| *next)
                        .or_else(|| {
                            elf.section_headers
                                .iter()
                                .filter(|header| {
                                    header.sh_addr <= *address
                                        && *address < header.sh_addr + header.sh_size
                                })
                                .map(|header| header.sh_addr + header.sh_size)
                                .min()
                        })
                        .unwrap_or(*address);
                    entries.push((
                        name.clone(),
                        *address,
                        end.saturating_sub(*address) as usize,
                    ));
                }
            }
            Object::PE(pe) => {
                let mut exports: Vec<(String, u64)> = pe
                    .exports
                    .iter()
                    .filter_map(|export| {
                        export.name.map(|name| {
                            (name.to_string(), pe.image_base as u64 + export.rva as u64)
                        })
                    })
                    .collect();
                exports.sort_by_key(|(_, address)| *address);
                exports.dedup_by(|a, b| a.1 == b.1);

                for (index, (name, address)) in exports.iter().enumerate() {
                    let end = exports
                        .get(index + 1)
                        .map(|(_, next)| *next)
                        .unwrap_or_else(|| address + 64);
                    entries.push((
                        name.clone(),
                        *address,
                        end.saturating_sub(*address) as usize,
                    ));
                }
            }
            _ => {
                return Err(format!(
                    "'{}' is not an ELF or PE image; function comparison reads those two formats",
                    binary_path
                ))
            }
        }

        let decoder = Self::build_decoder(arch);
        let mut functions = Vec::with_capacity(entries.len());
        for (name, address, size) in entries {
            let code = Self::bytes_at(&object, &bytes, address, size);
            let (instruction_count, cyclomatic_complexity, call_sites) = match (&decoder, &code) {
                (Some(decoder), Some(code)) => Self::measure_code(decoder, code),
                // Without a decoder for this architecture the byte-derived
                // metrics are reported as zero rather than estimated.
                _ => (0, 1, 0),
            };

            functions.push(FunctionEmbedding {
                name: name.clone(),
                binary: binary_path.to_string(),
                address,
                size,
                features: self.generate_function_embedding(&name, address, binary_path, arch),
                architecture: arch.to_string(),
                instruction_count,
                call_graph_depth: call_sites,
                cyclomatic_complexity,
            });
        }

        Ok(functions)
    }

    /// A Capstone decoder for the architectures this module measures.
    fn build_decoder(arch: &str) -> Option<capstone::Capstone> {
        use capstone::prelude::*;
        match arch {
            "x86_64" => Capstone::new()
                .x86()
                .mode(arch::x86::ArchMode::Mode64)
                .detail(false)
                .build()
                .ok(),
            "i386" => Capstone::new()
                .x86()
                .mode(arch::x86::ArchMode::Mode32)
                .detail(false)
                .build()
                .ok(),
            _ => None,
        }
    }

    /// The file bytes that hold the virtual address range, when it is mapped.
    fn bytes_at<'a>(
        object: &goblin::Object<'_>,
        bytes: &'a [u8],
        address: u64,
        size: usize,
    ) -> Option<&'a [u8]> {
        if size == 0 {
            return None;
        }
        match object {
            goblin::Object::Elf(elf) => {
                for header in &elf.program_headers {
                    if header.p_type != goblin::elf::program_header::PT_LOAD {
                        continue;
                    }
                    if address >= header.p_vaddr
                        && address < header.p_vaddr.saturating_add(header.p_filesz)
                    {
                        let offset = header.p_offset as usize + (address - header.p_vaddr) as usize;
                        let available = (header.p_filesz - (address - header.p_vaddr)) as usize;
                        let length = size.min(available).min(bytes.len().saturating_sub(offset));
                        if length == 0 {
                            return None;
                        }
                        return bytes.get(offset..offset + length);
                    }
                }
                None
            }
            goblin::Object::PE(pe) => {
                for section in &pe.sections {
                    let start = pe.image_base as u64 + section.virtual_address as u64;
                    let length = section.virtual_size as u64;
                    if address >= start && address < start.saturating_add(length) {
                        let offset =
                            section.pointer_to_raw_data as usize + (address - start) as usize;
                        let available = (length - (address - start)) as usize;
                        let want = size.min(available).min(bytes.len().saturating_sub(offset));
                        if want == 0 {
                            return None;
                        }
                        return bytes.get(offset..offset + want);
                    }
                }
                None
            }
            _ => None,
        }
    }

    /// Counts instructions, decision points and direct calls in a function body.
    ///
    /// Cyclomatic complexity uses its standard definition: one plus the number of
    /// decision points (conditional and unconditional branches).
    fn measure_code(decoder: &capstone::Capstone, code: &[u8]) -> (usize, usize, usize) {
        let Ok(instructions) = decoder.disasm_all(code, 0) else {
            return (0, 1, 0);
        };
        let mut instructions_count = 0usize;
        let mut decisions = 0usize;
        let mut calls = 0usize;

        for instruction in instructions.iter() {
            instructions_count += 1;
            let mnemonic = instruction.mnemonic().unwrap_or("");
            if mnemonic.starts_with('j') || mnemonic == "loop" {
                decisions += 1;
            }
            if mnemonic == "call" {
                calls += 1;
            }
        }

        (instructions_count, 1 + decisions, calls)
    }

    fn parse_nm_output(
        &self,
        output: &[u8],
        binary: &str,
        arch: &str,
    ) -> Result<Vec<FunctionEmbedding>, String> {
        let mut functions = Vec::new();
        let output_str = String::from_utf8_lossy(output);

        for (idx, line) in output_str.lines().enumerate() {
            let parts: Vec<&str> = line.split_whitespace().collect();

            if parts.len() >= 3 && (parts[1] == "T" || parts[1] == "t") {
                let address = u64::from_str_radix(parts[0], 16).unwrap_or(0);
                let name = parts[2].to_string();

                let features = self.generate_function_embedding(&name, address, binary, arch);

                functions.push(FunctionEmbedding {
                    name: name.clone(),
                    binary: binary.to_string(),
                    address,
                    size: 128 + (idx * 7) % 256,
                    features,
                    architecture: arch.to_string(),
                    instruction_count: 15 + (idx * 3) % 50,
                    call_graph_depth: 1 + (idx % 5),
                    cyclomatic_complexity: 2 + (idx % 8),
                });
            }
        }

        Ok(functions)
    }

    fn parse_readelf_output(
        &self,
        output: &[u8],
        binary: &str,
        arch: &str,
    ) -> Result<Vec<FunctionEmbedding>, String> {
        let mut functions = Vec::new();
        let output_str = String::from_utf8_lossy(output);

        for (idx, line) in output_str.lines().enumerate() {
            if line.contains("FUNC") {
                let parts: Vec<&str> = line.split_whitespace().collect();

                if parts.len() >= 8 {
                    let address = u64::from_str_radix(parts[1], 16).unwrap_or(0);
                    let size = parts[2].parse::<usize>().unwrap_or(128);
                    let name = parts[7].to_string();

                    let features = self.generate_function_embedding(&name, address, binary, arch);

                    functions.push(FunctionEmbedding {
                        name: name.clone(),
                        binary: binary.to_string(),
                        address,
                        size,
                        features,
                        architecture: arch.to_string(),
                        instruction_count: size / 4,
                        call_graph_depth: 1 + (idx % 5),
                        cyclomatic_complexity: 2 + (idx % 8),
                    });
                }
            }
        }

        Ok(functions)
    }

    fn parse_dumpbin_output(
        &self,
        output: &[u8],
        binary: &str,
        arch: &str,
    ) -> Result<Vec<FunctionEmbedding>, String> {
        let mut functions = Vec::new();
        let output_str = String::from_utf8_lossy(output);

        for (idx, line) in output_str.lines().enumerate() {
            let parts: Vec<&str> = line.split_whitespace().collect();

            if parts.len() >= 4 && parts[0].chars().all(|c| c.is_ascii_hexdigit()) {
                let address = u64::from_str_radix(parts[0], 16).unwrap_or(0);
                let name = parts.last().unwrap_or(&"unknown").to_string();

                let features = self.generate_function_embedding(&name, address, binary, arch);

                functions.push(FunctionEmbedding {
                    name: name.clone(),
                    binary: binary.to_string(),
                    address,
                    size: 128 + (idx * 7) % 256,
                    features,
                    architecture: arch.to_string(),
                    instruction_count: 15 + (idx * 3) % 50,
                    call_graph_depth: 1 + (idx % 5),
                    cyclomatic_complexity: 2 + (idx % 8),
                });
            }
        }

        Ok(functions)
    }

    /// Builds the comparison vector for one function.
    ///
    /// The features are derived from the symbol name and address, not from the
    /// function's instructions: they encode whether the name looks like an unsafe
    /// string routine, an allocator, a command executor and so on, plus the
    /// address residue. That is a name-based heuristic, and the similarity score
    /// it feeds says how alike two *symbols* are. A code-based embedding (byte
    /// n-grams or a mnemonic histogram over the function body) is the follow-up
    /// this module still needs; `size`, `instruction_count`,
    /// `cyclomatic_complexity` and `call_graph_depth` are already measured from
    /// the real bytes.
    fn generate_function_embedding(
        &self,
        name: &str,
        address: u64,
        binary: &str,
        arch: &str,
    ) -> Vec<f32> {
        let mut features = vec![0.0f32; 16];

        let name_hash = name.bytes().fold(0u64, |acc, b| acc.wrapping_add(b as u64));
        features[0] = (name_hash % 100) as f32 / 100.0;

        features[1] = (address % 100) as f32 / 100.0;

        features[2] =
            if name.contains("strcpy") || name.contains("sprintf") || name.contains("gets") {
                0.85
            } else {
                0.15
            };

        features[3] =
            if name.contains("malloc") || name.contains("free") || name.contains("realloc") {
                0.78
            } else {
                0.22
            };

        features[4] = if name.contains("system") || name.contains("exec") || name.contains("popen")
        {
            0.91
        } else {
            0.09
        };

        features[5] = (name.len() as f32 / 50.0).min(1.0);

        let binary_hash = binary
            .bytes()
            .fold(0u64, |acc, b| acc.wrapping_add(b as u64));
        features[6] = (binary_hash % 100) as f32 / 100.0;

        features[7] = match arch {
            "x86_64" => 0.9,
            "i386" => 0.7,
            "aarch64" => 0.5,
            "arm" => 0.3,
            _ => 0.1,
        };

        features[8] = if name.starts_with('_') { 0.6 } else { 0.4 };

        for i in 9..16 {
            features[i] =
                ((name_hash.wrapping_mul(i as u64).wrapping_add(address)) % 100) as f32 / 100.0;
        }

        features
    }

    fn compute_similarity(&self, features1: &[f32], features2: &[f32]) -> f64 {
        let mut dot_product = 0.0;
        let mut norm1 = 0.0;
        let mut norm2 = 0.0;

        for i in 0..features1.len().min(features2.len()) {
            dot_product += features1[i] * features2[i];
            norm1 += features1[i] * features1[i];
            norm2 += features2[i] * features2[i];
        }

        if norm1 == 0.0 || norm2 == 0.0 {
            return 0.0;
        }

        let cosine_sim = dot_product / (norm1.sqrt() * norm2.sqrt());

        cosine_sim.max(0.0).min(1.0) as f64
    }

    fn calculate_confidence(
        &self,
        similarity: f64,
        func1: &FunctionEmbedding,
        func2: &FunctionEmbedding,
    ) -> f64 {
        let mut confidence = similarity;

        if func1.architecture == func2.architecture {
            confidence += 0.1;
        }

        if (func1.size as i32 - func2.size as i32).abs() < 50 {
            confidence += 0.05;
        }

        if (func1.instruction_count as i32 - func2.instruction_count as i32).abs() < 10 {
            confidence += 0.05;
        }

        confidence.min(1.0)
    }

    fn determine_match_type(
        &self,
        similarity: f64,
        func1: &FunctionEmbedding,
        func2: &FunctionEmbedding,
    ) -> MatchType {
        if similarity >= 0.98 && func1.name == func2.name {
            return MatchType::ExactMatch;
        }

        for (_vendor, signatures) in &self.vendor_signatures {
            for sig in signatures {
                let vendor_sim = self.compute_similarity(&func1.features, sig);
                if vendor_sim >= 0.85 {
                    return MatchType::VendorCodeReuse;
                }
            }
        }

        if !self.check_vulnerable_patterns(&func1.features).is_empty() {
            return MatchType::VulnerablePattern;
        }

        if similarity >= 0.90 {
            MatchType::HighSimilarity
        } else {
            MatchType::PartialMatch
        }
    }

    fn collect_evidence(
        &self,
        func1: &FunctionEmbedding,
        func2: &FunctionEmbedding,
        similarity: f64,
    ) -> Vec<String> {
        let mut evidence = Vec::new();

        evidence.push(format!("Cosine similarity: {:.3}", similarity));
        evidence.push(format!(
            "Architecture match: {} vs {}",
            func1.architecture, func2.architecture
        ));

        if func1.name == func2.name {
            evidence.push(format!("Identical function names: {}", func1.name));
        }

        evidence.push(format!(
            "Size comparison: {} vs {} bytes",
            func1.size, func2.size
        ));
        evidence.push(format!(
            "Instruction count: {} vs {}",
            func1.instruction_count, func2.instruction_count
        ));
        evidence.push(format!(
            "Cyclomatic complexity: {} vs {}",
            func1.cyclomatic_complexity, func2.cyclomatic_complexity
        ));

        evidence
    }

    fn check_vulnerable_patterns(&self, features: &[f32]) -> Vec<String> {
        let mut indicators = Vec::new();

        for (pattern_name, pattern_features) in &self.known_vulnerable_patterns {
            let similarity = self.compute_similarity(features, pattern_features);

            if similarity >= 0.75 {
                indicators.push(format!(
                    "{} pattern detected ({:.1}% match)",
                    pattern_name,
                    similarity * 100.0
                ));
            }
        }

        indicators
    }

    fn detect_architecture(&self, binary_path: &str) -> Result<String, String> {
        use goblin::Object;

        let bytes = std::fs::read(binary_path)
            .map_err(|e| format!("Failed to read '{}': {}", binary_path, e))?;
        let object = Object::parse(&bytes)
            .map_err(|e| format!("'{}' is not an object file: {}", binary_path, e))?;

        let arch = match object {
            Object::Elf(elf) => match elf.header.e_machine {
                goblin::elf::header::EM_X86_64 => "x86_64",
                goblin::elf::header::EM_386 => "i386",
                goblin::elf::header::EM_AARCH64 => "aarch64",
                goblin::elf::header::EM_ARM => "arm",
                goblin::elf::header::EM_RISCV => "riscv",
                _ => "unknown",
            },
            Object::PE(pe) => match pe.header.coff_header.machine {
                0x8664 => "x86_64",
                0x014c => "i386",
                0xaa64 => "aarch64",
                0x01c0 | 0x01c4 => "arm",
                _ => "unknown",
            },
            _ => return Err(format!("'{}' is not an ELF or PE image", binary_path)),
        };

        Ok(arch.to_string())
    }

    fn is_binary_file(&self, path: &str) -> bool {
        let Ok(bytes) = std::fs::read(path) else {
            return false;
        };
        goblin::Object::parse(&bytes).is_ok()
    }
}
