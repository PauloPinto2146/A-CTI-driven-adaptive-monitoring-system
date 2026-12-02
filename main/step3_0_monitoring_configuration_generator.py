import ollama
import numpy as np
import json, jsonschema
import os
import sys

from dotenv import load_dotenv
from ollama import chat
from ollama import Client

from utils import (
    list_installed_programs,
    list_services,
    list_running_processes,
    get_ips_information,
)

from step3_1_prompt_builder import (
    llm_context_security_analysis,
    build_second_prompt,
    build_retry_prompt
)

from step3_2_syntax_verifier import (
	verify,
	verify_security
)

# ============================================================================================================================================

def get_ioc_values(ioc_array):
	iocs_values = []
	for ioc_set in ioc_array:
		for ioc_key, ioc_value in ioc_set.items():
			iocs_values.append(ioc_value)
	return iocs_values

# ============================================================================================================================================

def get_security_analysis(model, context_dict, sysmon_event_id, misp_event_id):
	load_dotenv()
	first_prompt = llm_context_security_analysis(context_dict, sysmon_event_id, misp_event_id)

	# Connects to local Ollama (no need for API Key)
	host = os.getenv("OLLAMA_HOST") #, "http://localhost:11434")
	api_key = os.getenv("OLLAMA_API_KEY")

	headers = {"Authorization": f"Bearer {api_key}"} if api_key else None
	client = Client(host=host, headers=headers)

	try:
		messages = [{'role': 'user', 'content': first_prompt}]
		response = client.chat(model=model, messages=messages)

		security_analysis = response['message']['content']
		with open(f"execution_results_{misp_event_id}/security_analysis_{sysmon_event_id}.md", "w") as f:
			f.write(security_analysis)

	except Exception as e:
		print(f"Error while trying to call model '{model}' in first prompt: {e}")
		return

	return messages, security_analysis, client

# ============================================================================================================================================

def get_sysmon_config(model, client, messages, security_analysis, ap_names, iocs, sysmon_event_id, misp_event_id):
	# SECOND PROMPT
	second_prompt = build_second_prompt(ap_names, iocs, sysmon_event_id, misp_event_id)
	messages2 = messages + [{'role':'assistant', 'content': security_analysis}, {'role':'user','content': second_prompt}]

	try:
		response2 = client.chat(model, messages=messages2)
		sysmon_snippet = response2['message']['content'].replace("```xml","").replace("```","")

		with open(f"execution_results_{misp_event_id}/sysmon_snippet_{sysmon_event_id}.md", "w") as f:
			f.write(sysmon_snippet)

	except Exception as e:
		print(f"Error while trying to call model '{model}' in second prompt: {e}")
		return
	return messages2, sysmon_snippet, client			
	
# =================================================================================================================================================================================================================================

def retry_invalid_config(model, sysmon_snippet, sysmon_event_id, misp_event_id):

	load_dotenv()

	# Connects to local Ollama (no need for API Key)
	host = os.getenv("OLLAMA_HOST") #, "http://localhost:11434")
	api_key = os.getenv("OLLAMA_API_KEY")

	headers = {"Authorization": f"Bearer {api_key}"} if api_key else None
	client = Client(host=host, headers=headers)

	retry_prompt = build_retry_prompt(sysmon_snippet, sysmon_event_id)

	try:
		messages = [{'role': 'user', 'content': retry_prompt}]
		response = client.chat(model, messages=messages)
		sysmon_retry_res = response['message']['content']

		with open(f"execution_results_{misp_event_id}/retry_prompt_{sysmon_event_id}.md", "w") as f:
			f.write(retry_prompt)
	except Exception as e:
		print(f"Error while trying to call model '{model}' in second prompt: {e}")
		return
	return sysmon_retry_res		

# =================================================================================================================================================================================================================================

def llm_call(context_dict, sysmon_event_id, misp_event_id):

	model = "gpt-oss:120b-cloud"

	print("Building security analysis...")
	messages, security_analysis, client = get_security_analysis(model, context_dict, sysmon_event_id, misp_event_id)
	print("Building sysmon config...")
	messages2, sysmon_res, client = get_sysmon_config(model, client, messages, security_analysis, context_dict.get("attack_pattern_names"), get_ioc_values(context_dict.get("ioc_array")), sysmon_event_id, misp_event_id)

	return security_analysis, sysmon_res

# =================================================================================================================================================================================================================================

def llm_call_retry(sysmon_snippet, sysmon_event_id, misp_event_id):

	model = "gpt-oss:120b-cloud"

	print(f"Asking LLM to retry invalid sysmon snippet id {sysmon_event_id} ...")
	return retry_invalid_config(model, sysmon_snippet, sysmon_event_id, misp_event_id)

# =================================================================================================================================================================================================================================

def produce_sysmon_snippets(context_dict, misp_event_id):
	sysmon_snippets = []

	context_dict_except_hash_algorithms = dict(list(context_dict.items())[:-1])

	i = 0
	sysmon_snippets_file = f"execution_results_{misp_event_id}/sysmon_snippets_{misp_event_id}.json"

	if not os.path.exists(sysmon_snippets_file):
		for sysmon_event_id, context_value in context_dict_except_hash_algorithms.items():
			
			# Events 4 and 16 are not filterable in the sysmon configuration file (https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon)
			if int(sysmon_event_id) != 4 and int(sysmon_event_id) != 16:
				i += 1
				print(f"Calling the LLM for sysmon event ID {sysmon_event_id} ({i}/{len(context_dict)})")
				security_analysis, sysmon_snippet = llm_call(context_value, sysmon_event_id, misp_event_id)
				
				# Check validity and retry if needed:
				fail_count = 0
				check_flag = False
				retried = False
				while fail_count < 5 and not check_flag:
					valid_bool = verify(sysmon_snippet, sysmon_event_id)
					if not valid_bool:
						fail_count += 1
						with open(f"execution_results_{misp_event_id}/failed_attempt{fail_count}_{misp_event_id}_sysmonID{sysmon_event_id}.xml", "w") as f:
							f.write(sysmon_snippet)
						sysmon_snippet = llm_call_retry(sysmon_snippet, sysmon_event_id, misp_event_id)
						retried = True
					else:
						check_flag = True
						if retried:
							with open(f"execution_results_{misp_event_id}/successful_retry_sysmonID{sysmon_event_id}.xml", "w") as f:
								f.write(sysmon_snippet)
						sysmon_snippets.append({
								sysmon_event_id : {
									"security_analysis": security_analysis,
									"sysmon_snippet": sysmon_snippet
								}
							}
						)
			else:
				i += 1
				print(f"Skipping sysmon ID {sysmon_event_id} since it is not filterable in the configuration file ({i}/{len(context_dict)})")
		with open(sysmon_snippets_file, "w") as f:
			json.dump(sysmon_snippets, f, indent = 4)
	else:
		with open(sysmon_snippets_file, "r") as f: 
			sysmon_snippets = json.load(f)
	return sysmon_snippets

# =================================================================================================================================================================================================================================
# =================================================================================================================================================================================================================================
# =================================================================================================================================================================================================================================

from step3_1_prompt_builder import security_subcategories_prompts, build_security_retry_pormpt

from openai import OpenAI

def llm_call_subcategories_second(context, misp_event_id, max_retries=3):
    jobs = security_subcategories_prompts(context)
    load_dotenv()
    client = OpenAI(base_url="https://openrouter.ai/api/v1",
                    api_key=os.getenv("OPENROUTER_API_KEY"), timeout=900)
    model = "nvidia/nemotron-3-nano-omni-30b-a3b-reasoning:free"
    output_dir = f"execution_results_{misp_event_id}"
    os.makedirs(output_dir, exist_ok=True)
    responses = {}

    for i, job in enumerate(jobs, start=1):
        ap_id, schema = job["ap_id"], job["schema"]
        messages = [{"role": "user", "content": job["prompt"]}]
        data = None

        for attempt in range(1, max_retries + 1):
            try:
                response = client.chat.completions.create(
                    model=model, messages=messages, temperature=0, max_tokens=8192,
                    response_format={"type": "json_schema",
                                     "json_schema": {"name": "sacl_rules",
                                                     "strict": True,
                                                     "schema": schema}},
                    extra_body={"reasoning": {"effort": "low"},
                                "provider": {"require_parameters": True}},
                )
                content = response.choices[0].message.content or ""
                data = json.loads(content)
                jsonschema.validate(data, schema)
                break
            except (json.JSONDecodeError, jsonschema.ValidationError) as err:
                print(f"{ap_id}: invalid output (attempt {attempt}): {err}")
                messages += [{"role": "assistant", "content": content},
                             {"role": "user", "content": f"Invalid output: {err}. Return only valid JSON following the schema."}]
                data = None
            except Exception as err:      # erro de API (ex.: modelo sem suporte)
                print(f"{ap_id}: API error: {err}")
                break

        responses[ap_id] = data
        with open(os.path.join(output_dir, f"sacl_{ap_id}.json"), "w", encoding="utf-8") as f:
            json.dump(data, f, indent=2)

    return responses

def llm_call_subcategories(context, misp_event_id):
	jobs = security_subcategories_prompts(context)
	load_dotenv()
	responses = {}

	output_dir = os.path.join("results", "results_security", f"llm_results_{misp_event_id}")
	os.makedirs(output_dir, exist_ok=True)

	USE_LOCAL = False  

	if USE_LOCAL:
		host = "http://localhost:11434"
		model = "qwen3.8:27b" #"gpt-oss:20b"
		headers = None
	else:
		host = os.getenv("OLLAMA_HOST")
		api_key = os.getenv("OLLAMA_API_KEY")
		model = "gpt-oss:120b-cloud"
		headers = {"Authorization": f"Bearer {api_key}"} if api_key else None

	client = Client(host=host, headers=headers, timeout=900)

	i = 0
	for job in jobs:
		try:
			i += 1
			ap_id, schema, prompt = job["ap_id"], job["schema"], job["prompt"]
			
			messages = [{'role': 'user', 'content': prompt}]
			print(f"Calling the model {model}...")
			response = client.chat(
							model=model, 
							messages=messages, 
							format=schema,
							think = "high",
							options={
							"temperature": 0,
							"seed": 42,
							"num_ctx": 32768,
							"num_predict": 16384
							})
			print(f"LLM call done ({i}/{len(jobs)}).")

			raw_res = response['message']['content']
			print("done_reason:", response.get("done_reason"),
					"| prompt_tokens:", response.get("prompt_eval_count"),
					"| output_tokens:", response.get("eval_count"))

			bool_res, final_result, reason = verify_security(raw_res)
			retry_count = 0
			while not bool_res and retry_count < 5:
				retry_count += 1
				print(f"Invalid result. Calling the model {model}...")
				retry_prompt = build_security_retry_pormpt (bool_res, res, reason)
				messages = [{'role': 'user', 'content': retry_prompt}]
				response = client.chat(
								model=model, 
								messages=messages, 
								format=schema,
								think = "low",
								options={
								"temperature": 0,
								"seed": 42,
								"num_ctx": 32768,
								"num_predict": 8192
								})
				print(f"LLM call done ({i}/{len(jobs)}).")

				raw_res = response['message']['content']
				print("done_reason:", response.get("done_reason"),
						"| prompt_tokens:", response.get("prompt_eval_count"),
						"| output_tokens:", response.get("eval_count"))
				bool_res, final_result, reason = verify_security(raw_res)

			if bool_res:
				responses[ap_id] = final_result
				with open(f"results\\results_security\\llm_results_{misp_event_id}\\subcategories_{i}_{ap_id}.json", "w", encoding="utf-8") as f:
					json.dump(final_result, f, indent = 4)
			else:
				print(f"[WARN] {ap_id} continua inválido após {retry_count} retries: {reason}")
				responses[ap_id] = final_result
				with open(f"results\\results_security\\llm_results_{misp_event_id}\\INVALID_subcategories_{i}_{ap_id}.json", "w", encoding="utf-8") as f:
					f.write(final_result)

		except Exception as e:
			print(f"Error while trying to call model '{model}' in first prompt: {e}")
			return

	for ap_id, r in responses.items():
		with open(f"results\\results_security\\llm_results_{misp_event_id}\\subcategories_total.json", "a", encoding="utf-8") as f:
			f.write(f"{ap_id}\n\n")
			f.write(r)

	return responses


def get_subcategories_security(context_dict, misp_event_id):

	all_context_entry = context_dict.get("0")

	return llm_call_subcategories(all_context_entry, misp_event_id)