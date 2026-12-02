import json
import os
import sys

from dotenv import load_dotenv
from pathlib import Path
from utils import get_sysmon_event_name


# utils

def format_dict(d):
	return "\n".join(f"{k}: {v}" for k, v in d.items())

def format_examples(examples):
	return "\n\n".join(f"<example>\n{e}\n</example>" for e in examples)

# ======================================================
# ============= Sysmon context extraction ============== 
# ======================================================


SYSMON_CONTEXT_DIR = Path("sysmon_context")

def load_examples(directory, prefix):
    # Files are like: include(...).xml / exclude(...).xml
    return [
        p.read_text(encoding="utf-8").strip()
        for p in sorted(directory.glob(f"{prefix}*.xml"))
    ]

def get_sysmon_event_context(sysmon_event_id):
    with open(SYSMON_CONTEXT_DIR / "sysmon_context.json", encoding="utf-8") as f:
        whole_context = json.load(f)
    event_context = whole_context.get(str(sysmon_event_id), {})
    description = event_context.get("sysmon_event_description", "")
    tags = event_context.get("sysmon_tags", {})
    conditions = whole_context.get("Conditions", {})
    event_dir = SYSMON_CONTEXT_DIR / str(sysmon_event_id)
    include_examples = load_examples(event_dir, "include")

    exclude_examples = load_examples(event_dir, "exclude")
    return description, tags, conditions, include_examples, exclude_examples

# ======================================================
# ============== PROMPT BUILDING FOR LLM =============== 
# ======================================================

# ---------- First prompt building ----------

def llm_context_security_analysis(context_dict, sysmon_event_id, misp_event_id):
	description, tags, _, _, _ = get_sysmon_event_context(sysmon_event_id)
	sysmon_event = get_sysmon_event_name(sysmon_event_id)

	security_analysis_instruction = f"""
.Task:
	Produce a Sysmon monitoring requirements analysis specifically for
	EventID {sysmon_event_id}: {description}\n\n

.Reported threat data:
	- Attack patterns: {context_dict.get("attack_pattern_names")}
	- Indicators of compromise: {context_dict.get("ioc_array")}
	{f"- Vulnerabilities: {context_dict.get('cves')}" if context_dict.get("cves") else ""}

.Requirements:
	1. Only recommend activity that this event type can record
	2. Avoid monitoring recommendations unrelated to the reported threat
	3. Include all information necessary to observe the reported activity, and nothing else
	4. Do not generate Sysmon configuration XML
	5. The output will be consumed by another LLM that generates the configuration, so be objective

.For each monitoring recommendation, identify its source using exactly one of these labels:

	[IOC]
	Use when the recommendation directly monitors a concrete value explicitly present in the provided threat intelligence, such as a filename, hash, IP address, domain, port, or registry value.
	Only use the exact values provided in the context.

	[BEHAVIOR]
	Use when the recommendation monitors behavior explicitly described by the provided ATT&CK or vulnerability context.
	Do not introduce concrete values that are not present in the provided context.

	[DERIVED]
	Use only when the recommendation is a reasonable monitoring consequence of the provided context but is not explicitly stated by an IoC, ATT&CK analytic, or vulnerability description.
	Do not introduce concrete values for DERIVED recommendations.

Each recommendation must be expressible with these fields:
	{format_dict(tags)}
Every recommendation must be traceable to the provided context.
If a recommendation cannot be justified by the provided context, do not include it.

.Output format (plain text):
	One recommendation per line:
	[LABEL] <what to observe> | Source: <ATT&CK ID, CVE, or IoC key>
	If nothing in the context can be observed through this event type,
	output exactly: NO RECOMMENDATIONS

When omitting any indicator of compromise in {context_dict.get("ioc_array")} and any attack pattern in {context_dict.get("attack_pattern_names")}, explain why it was not considered in the security analysis.
	"""

	attack_pattern_context = context_dict.get("attack_pattern_context")
	ioc_dict = context_dict.get("ioc_dict")
	vul_context = context_dict.get("vul_context")

	attack_pattern_context_string = ""
	for a in attack_pattern_context:
		attack_pattern_context_string += f"{a}\n" 

	first_prompt =  f"""
.Context:
	Attack pattern context: {attack_pattern_context}
	{f"Vulnerability context: {vul_context}" if vul_context else ""}

{security_analysis_instruction}
"""
	
	with open(f"execution_results_{misp_event_id}/security_analysis_prompt_{sysmon_event_id}.md", "w") as f:
		f.write(first_prompt)
	return first_prompt	


# ---------- Second prompt building ----------

def build_second_prompt(ap_names, iocs, sysmon_event_id, misp_event_id):
	description, tags, conditions, include_examples, exclude_examples = get_sysmon_event_context(sysmon_event_id)
	sysmon_event_name = get_sysmon_event_name(sysmon_event_id)

	second_prompt = f"""
.Context:
	EventID {sysmon_event_id}: {description}

	These are the applicable tags that you can use:
	{format_dict(tags)}

	ONLY use these conditions:
	{format_dict(conditions)}
	Do NOT use any other variation like "end with any" or "image any". That will result in an invalid output.

.Examples
	Examples of rules that exclude benign noise:
	{format_examples(exclude_examples)}

	Examples of rules that include suspicious activity:
	{format_examples(include_examples)}

.Instruction:
	The previous security analysis contains monitoring recommendations classified as [IOC], [BEHAVIOR], or [DERIVED].
	Your task is to translate those recommendations into valid Sysmon {sysmon_event_name} snippet of the sysmon configuration file.

.Requirements
	- Use exclude rules only for well-known benign noise, and never for anything that matches the indicators or techniques identified in the analysis.
	- DO NOT invent specific file paths, folder names, or hashes that were not explicitly given in the IoCs context or the security analysis. 
	- Be aware that the \"Image\" field in Sysmon is a full path or a single file and its extension.
	- Do NOT implement monitoring rules outside of the reported attack patterns: {ap_names}
	- Remember to consider the reported indicators of compromise: {iocs}
	- Use groupRelation="and" only when all child conditions describe a single monitoring requirement and must simultaneously be true
	- The event element (e.g., <RegistryEvent>) MUST contain only the "onmatch" attribute. NEVER add a "name" attribute to an event element.

ONLY output the xml.
	"""
	with open(f"execution_results_{misp_event_id}/generation_prompt_{sysmon_event_id}.md", "w") as f:
		f.write(second_prompt)
	return second_prompt	


# ---------- Retry prompt building ----------

def build_retry_prompt(sysmon_snippet, sysmon_event_id):
	description, tags, conditions, include_examples, exclude_examples = get_sysmon_event_context(sysmon_event_id)

	sysmon_event_name = get_sysmon_event_name(sysmon_event_id)

	retry_prompt = f"""
.The following Sysmon configuration was REJECTED by Sysmon:
{sysmon_snippet}


.Recall the valid Sysmon tags:
	{format_dict(tags)}

.Recall the valid Sysmon conditions:
	{format_dict(conditions)}
	Do NOT use any other variation like "end with any" or "image any". That will result in an invalid output.

.Examples
	Examples of rules that exclude benign noise:
	{format_examples(exclude_examples)}

	Examples of rules that include suspicious activity:
	{format_examples(include_examples)}

.Task:
	Fix the configuration so that Sysmon accepts it.


.Rules:
	- Keep the structure exactly as in the examples: a <RuleGroup name="" groupRelation="or"> containing the event element (e.g. <ProcessCreate onmatch="include">) and then the rules
	- Preserve every rule and every IOC value. Do not delete, add or merge rules
	- If a condition is invalid, replace it with the closest valid one that keeps the same meaning
	- Only use the valid tags and conditions mentioned earlier
	- Escape special characters in values (&amp; &lt; &gt;)
	- The event element (e.g., <RegistryEvent>) MUST contain only the "onmatch" attribute. NEVER add a "name" attribute to an event element.

Output ONLY the corrected XML. No markdown fences, no explanations.
"""

	
	return retry_prompt	

# ----------------------------------------------
# ---------- Security prompt building ----------
# ----------------------------------------------


def parse_security_context(security_context):

	res_entries = {}

	with open("security_context\\SACL_context.json", "r") as f:
		sacl_context = json.load(f)

	sacl_subcategories = sacl_context.get("SACL")

	for ap_id, entry in security_context.items():
		for e in entry:
			if e.get("subcategory") in sacl_subcategories:
				if res_entries.get(ap_id):
					res_entries[ap_id].append(e)
				else:
					res_entries[ap_id] = [e]

	return res_entries

def structure_context(context):

	with open("security_context\\subcategories.json", "r", encoding="utf-8") as f:
		subcategories_json = json.load(f)

	security_context = context.get("security_categories")
	attack_pattern_context = context.get("attack_pattern_context", [])

	res = {}
	

	# Not every subcategory needs SACL, so, filter only the ones that really need
	parsed_security_context = parse_security_context(security_context)

	for ap_id, event_ids in parsed_security_context.items():
		file_system_flag = False
		registry_flag = False

		attack_pattern_context_string = ""
		attack_pattern_context_string += attack_pattern_context.get(ap_id)

		security_context_string = ""
		for event_entry in event_ids:
			security_context_string += f"""
Event {event_entry.get("id")} (subcategory {event_entry.get("subcategory")}:
	- Summary: {event_entry.get("summary")}
			\n"""
			if event_entry.get("subcategory") == "File System":
				file_system_flag = True
			if event_entry.get("subcategory") == "Registry":
				registry_flag = True
		
		res[ap_id] = {
			"attack_pattern_context_string": attack_pattern_context_string,
			"security_context_string": security_context_string,
			"file_system_flag": file_system_flag,
			"registry_flag": registry_flag
		}

	return res


AUDIT = {"type": "array", "items": {"type": "string", "enum": ["Success","Failure"]}, "minItems": 1}
PROP  = {"type": "string", "enum": ["NoPropagateInherit","InheritOnly"]}
INH = {"type": "string", "enum": ["ContainerInherit","ObjectInherit"]}


FS_RIGHTS = ["ListDirectory","ReadData","CreateFiles", "WriteData","AppendData", "CreateDirectories",
			"ReadExtendedAttributes", "WriteExtendedAttributes","ExecuteFile","Traverse", 
			"DeleteSubdirectoriesAndFiles","ReadAttributes","WriteAttributes","Delete",
			"ReadPermissions", "ReadAndExecute", "Modify", "ChangePermissions","TakeOwnership",
			"Synchronize", "FullControl"]

REG_RIGHTS = ["QueryValues","SetValue","CreateSubKey","EnumerateSubKeys",
			"Notify","CreateLink","Delete","ReadPermissions", "WriteKey",
			"ExecuteKey", "ReadKey", "ChangePermissions", "TakeOwnership", "FullControl"]

def rule_schema(rights):
    return {
        "type": "array",
        "items": {
            "type": "object",
            "properties": {
                "path": {"type": "string"},
                "rights": {"type": "array", "items": {"type": "string", "enum": rights}, "minItems": 1},
                "inheritanceFlags": {"type": "array", "items": INH},
                "propagationFlags": {"type": "array", "items": PROP},
                "justification": {"type": "string"},
                "derivation": {"type": "string", "enum": ["attack_pattern", "threat_description", "vulnerability"]}
            },
            "required": ["path","rights","inheritanceFlags","propagationFlags", "justification", "derivation"],
            "additionalProperties": False,
        },
    }

def build_schema(file_system_flag, registry_flag):
    props = {}
    if file_system_flag:
        props["fileRules"] = rule_schema(FS_RIGHTS)
    if registry_flag:
        props["registryRules"] = rule_schema(REG_RIGHTS)
    return {
        "type": "object",
        "properties": props,
        "required": list(props),
        "additionalProperties": False,
    }

def security_subcategories_prompts(context):
	res = []

	threat_description = context.get("threat_description")
	vul_context = context.get("vul_context", [])

	llm_context = structure_context(context)

	prompts = []
	schemas = []

	for ap_id, entry in llm_context.items():

		fs  = entry.get("file_system_flag")
		reg = entry.get("registry_flag")

		allowed = f"""Allowed values (use ONLY these):
	- propagationFlags: None | NoPropagateInherit (Specifies that the access control entry is not propagated to child objects.) | InheritOnly (Specifies that the access control entry is propagated only to child objects. This includes both container and leaf child objects.)
	"""

		fs_block = ""
		if fs:
			fs_block = f"""
	fileRules (file system paths; follow the common standard windows paths):
	- "path" MUST contain the file of directory path. Do not use "key" as the field name.
	- rights (individual rights only, no composites): {", ".join(FS_RIGHTS)}
	- inheritanceFlags: None (The access control entry is not inherited by child objects.) | ContainerInherit (The access control entry is inherited by child container objects.) | ObjectInherit (The access control entry is inherited by child leaf objects.)
	"""

		reg_block = ""
		if reg:
			reg_block = f"""
	registryRules (PowerShell provider format, e.g. HKLM:\\SYSTEM\\CurrentControlSet\\Services\\Tcpip\\Parameters;
any standard Windows registry key):
	- "path" MUST contain the registry key path. Do not use "key" as the field name.
	- rights (individual rights only): {", ".join(REG_RIGHTS)}
	- inheritanceFlags: None (The access control entry is not inherited by child objects.) | ContainerInherit (The access control entry is inherited by child container objects.) | ObjectInherit (The access control entry is inherited by child leaf objects.)
	"""

		outputs = " and ".join(k for k, on in (("fileRules", fs), ("registryRules", reg)) if on)

		prompt = f"""
A threat report exposes:
{threat_description}

With the following attack pattern:
{entry.get("attack_pattern_context_string")}

With the following vulnerabilities:
{vul_context}

How to use the context:
- The attack pattern defines WHICH behavior the rules must be able to detect.
- The threat report describes a whole campaign; this attack pattern is only one of the
  behaviours in it. Use the report only for details of THIS behaviour (paths, keys,
  tools). Ignore the parts about other behaviours.
- The vulnerabilities are background on how the threat may gain initial access. Do not
  derive rules from them unless they name a file or registry location on the monitored
  host.
- Only add a rule if it is supported by the attack pattern or by the report.

The attack pattern {ap_id} is monitored using these Windows security events:
{entry.get("security_context_string")}

These events are only generated if a System Access Control List (SACL) is defined.

Task:
Select which objects should receive a SACL audit rule so that the events above are generated
for this attack pattern. Prefer the narrowest path that captures the behaviour.
Return a JSON object with the keys: {outputs}.

{allowed}
{fs_block}{reg_block}
EVIDENCE AND DISCRIMINATION RULES:
1. A relevant object is not enough. The object must be specific enough that an audit
   event would distinguish the malicious behaviour from normal system activity.
2. Do not audit execution of built-in Windows binaries unless the report identifies a
   specific malicious modification, replacement, side-loading path or unusual execution
   context.
3. Do not audit read access to widely used Windows registry keys unless the report
   identifies a highly specific and unusual key.
4. For a technique whose primary observable behaviour is process, API, token or command
   activity, return empty SACL rules unless the report identifies a concrete file or
   registry object directly used by that behaviour.
5. Separate persistence from the technique being audited. Do not add Run, Services or
   TaskCache rules merely because the malware campaign has persistence.

For every rule, include:
- "inheritanceFlags" and "propagationFlags" that MUST be JSON arrays of strings (use [] for none), never a string.
- "justification": a concise explanation of why this exact object and access right
  will generate an event relevant to the attack pattern.
- "derivation": if the rule if derived from the threat description, vulnerabilities or technique referenced.
	"""
		with open(f"results\\results_security\\security_prompt{ap_id}.txt", "w", encoding="utf-8") as f:
			f.write(prompt)

		res.append({"ap_id": ap_id, "prompt": prompt, "schema": build_schema(entry["file_system_flag"], entry["registry_flag"])})

		print(f"Built prompt for {ap_id}")

	return res

def build_security_retry_pormpt(bool_res, res, reason):
	if not bool_res:
		return f"""The JSON below was generated for a SACL audit-rule selection task but failed validation.

Validation error:
{reason}

Invalid output:
{res}

Required format (only these two top-level keys):
{{"fileRules": [...], "registryRules": [...]}}

Each rule has exactly these keys:
"path" (string), "rights" (array of strings), "inheritanceFlags" (array of strings),
"propagationFlags" (array of strings), "justification" (string), "derivation" (string).
Use [] for "no flags". Never use a string where an array is required.

Allowed values:
- fileRules rights: {FS_RIGHTS}
- registryRules rights: {REG_RIGHTS}
- inheritanceFlags: {INH}
- propagationFlags: {PROP}

Fix ONLY what is needed to resolve the error. Do not add, remove or reorder rules, and do not
change paths, justifications or derivations. Do not reconsider whether the rules are appropriate.
If a value is invalid, replace it with the closest allowed value with the same meaning.

Return only the corrected JSON object, with no markdown fences and no commentary."""
	else:
		return ""