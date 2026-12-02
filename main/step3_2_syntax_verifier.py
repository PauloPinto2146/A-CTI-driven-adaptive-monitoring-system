import os
import subprocess
import re
import json

from pathlib import Path
from dotenv import load_dotenv

# ====================================================================================
# ===================================Sysmon===========================================
# ====================================================================================

def verify(xml_str, event_id):
	load_dotenv()
	path = os.getenv("SYSMON_CONFIG_FILE_PATH")
	Path(path).write_text(xml_str, encoding="utf-8")

	result = subprocess.run(
		[os.getenv("SYSMON_EXE"), "-c", path],
		capture_output=True,
	)

	# Sysmon costuma emitir UTF-16-LE; fallback para utf-8 se não for
	raw = result.stdout or b""
	try:
		output = raw.decode("utf-16-le")
		if "Sysmon" not in output and "onfiguration" not in output:
			output = raw.decode("utf-8", errors="replace")
	except UnicodeDecodeError:
		output = raw.decode("utf-8", errors="replace")

	valid = "Configuration file validated." in output

	if not valid:
		print(f"The sysmon configuration event {event_id} is invalid.")
	else:
		print(f"The sysmon configuration event {event_id} is valid.")
		
	return valid

# ====================================================================================
# ==================================Security==========================================
# ====================================================================================

audit_values = ["Success","Failure"]
propagationFlags_values = ["NoPropagateInherit","InheritOnly"]
inheritanceFlags_values = ["ContainerInherit","ObjectInherit"]

fsRights_values = ["ListDirectory","ReadData","CreateFiles", "WriteData","AppendData", "CreateDirectories",
			"ReadExtendedAttributes", "WriteExtendedAttributes","ExecuteFile","Traverse", 
			"DeleteSubdirectoriesAndFiles","ReadAttributes","WriteAttributes","Delete",
			"ReadPermissions", "ReadAndExecute", "Modify", "ChangePermissions","TakeOwnership",
			"Synchronize", "FullControl"]

resRights_values = ["QueryValues","SetValue","CreateSubKey","EnumerateSubKeys",
			"Notify","CreateLink","Delete","ReadPermissions", "WriteKey",
			"ExecuteKey", "ReadKey", "ChangePermissions", "TakeOwnership", "FullControl"]

auditFlag_values = ["Success", "Failure"]

REGISTRY_PREFIXES = ("HKLM:\\", "HKCU:\\", "HKU:\\", "HKCR:\\")

def validate_registry_path(path: str) -> bool:
    return path.startswith(REGISTRY_PREFIXES) and validate_path(path)

def validate_path(path: str):
    if not path or not path.strip():
        return False
    return True

def verify_security(result):
	#Note: If result is not correct, return the input result for the retry prompt

	# Extract JSON content
	pattern = r"\{.*\}"
	match = re.search(pattern, result, re.DOTALL)

	if not match:
		return False, result, "structure is invalid"

	try:
		verified_result = json.loads(match.group(0))
	except json.JSONDecodeError as e:
		print(f"Invalid JSON: {e}")
		return False, result, "structure is invalid"

	# It needs to have a fileRules or registryRules key ONLY
	keys = list(verified_result.keys())
	if "fileRules" in keys or "registryRules" in keys:
		keys.remove("registryRules")
		keys.remove("fileRules")
		if len(keys) > 0:
			return False, result, "invalid extra keys, only fileRules and registryRules keys are allowed"

	# Check for typical "\*" in path that LLM sometimes uses, remove it and add ContainerInherit

	fileRules = verified_result.get("fileRules")
	if fileRules is None:
		return False, result, "Missing fileRules"
	for fr in fileRules:
		path = fr.get("path")
		if not path:
			return False, result, "path key missing"
		if path.endswith("\\*"):
			fr["path"] = path[:-2]			
			flags = set(fr.get("inheritanceFlags") or [])
			flags.add("ContainerInherit")
			fr["inheritanceFlags"] = sorted(flags)

	registryRules = verified_result.get("registryRules")
	if registryRules is None:
		return False, result, "Missing registryRules"
	for rr in registryRules:
		path = rr.get("path")
		if not path:
			return False, result, "path key missing"
		if path.endswith("\\*"):
			rr["path"] = path[:-2]			
			flags = set(rr.get("inheritanceFlags") or [])
			flags.add("ContainerInherit")
			rr["inheritanceFlags"] = sorted(flags)

	# Check if the values are the ones valid
	for fr in fileRules:
		if fr.get("path") == None or fr.get("rights") == None or fr.get("inheritanceFlags") == None or fr.get("propagationFlags") == None:
			return False, result, "Missing mandatory keys in fileRules"
		else:
			# check path value
			if not validate_path(fr.get("path")):
				return False, result, f"invalid file path value: {fr.get("path")}"
			# check rights values
			for r in fr.get("rights"):
				if r not in fsRights_values:
					return False, result, f"invalid values in file system rights ({r})"
			# check inheritanceFlags values
			for r in fr.get("inheritanceFlags"):
				if r not in inheritanceFlags_values:
					return False, result, f"invalid values in file system inheritanceFlags ({r})"
			# check propagationFlags values
			for r in fr.get("propagationFlags"):
				if r not in propagationFlags_values:
					return False, result, f"invalid values in file system propagationFlags ({r})"

	registryRules = verified_result.get("registryRules")
	for rr in registryRules:
		if rr.get("path") == None or rr.get("rights") == None or rr.get("inheritanceFlags") == None or rr.get("propagationFlags") == None:
			return False, result, "Missing mandatory keys in registryRules"
		else:
			# check path value
			if not validate_path(rr.get("path")):
				return False, result, f"invalid registry path value: {rr.get("path")}"
			# check rights values
			for r in rr.get("rights"):
				if r not in resRights_values:
					return False, result, f"invalid values registry in rights ({r})"
			# check inheritanceFlags values
			for r in rr.get("inheritanceFlags"):
				if r not in inheritanceFlags_values:
					return False, result, f"invalid values registry in inheritanceFlags ({r})"
			# check propagationFlags values
			for r in rr.get("propagationFlags"):
				if r not in propagationFlags_values:
					return False, result, f"invalid values registry in propagationFlags ({r})"

	# Return False if not valid, if true, also return the verified_value
	return True, verified_result, "valid"

if __name__ == "__main__":
	with os.scandir("results\\results_security\\llm_results_3945\\") as entries:
		for entry in entries:
			if "total" in entry.path:
				continue
			with open(entry.path, "r") as f:
				content = f.read()
			bool_res, res, reason = verify_security(content)
			print(f"{bool_res} - {reason}")