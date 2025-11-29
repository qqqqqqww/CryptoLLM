# CryptoLLM

Document for paper *CryptoLLM: Harnessing the Power of LLMs to Detect Cryptographic API Misuse*, accepted to the European Symposium on Research in Computer Security (ESORICS) 2024, Bydgoszcz, Poland.


## Introduction
This code allows you to run CryptoLLM, a cryptographic API misuse detection tool.

The following is the workflow of CryptoLLM:
<p align="center"><img src="./overview.png"></p>


## Requirements
### Environment
- Ubuntu 18.04 server equipped with an Intel (R) Xeon (R) CPU at 3.10GHz, 251.0 GB RAM
- NVIDIA Tesla V100-PCIe GPU with 32GB memory
- Python 3.8.19
- JDK 17.0.7


### Install
1. The `requirements.txt` file lists all libraries for running, which are installed using:
```
pip install -r requirements.txt
```

2. To decompile the APK, you have to install [Jadx](https://github.com/skylot/jadx), a tool that requires JDK 11 or higher to run, in `tool/`.



## Model
We use four models (**CodeBERT-base**, **CodeGPT-small**, **CodeT5-small**, **ELECTRA-base**) in our experiments.

You can train these models and apply them to CryptoLLM.

### Dataset
* Original Dataset: 17,661 (benign: 8,689/misuse: 8,972)
  * train: `train/dataset/train_dataset.jsonl`
  * valid: `train/dataset/valid_dataset.jsonl`
  * test: `train/dataset/test_dataset.jsonl`
* Original + Mutated Dataset: 97,962 (benign: 41,018/misuse: 56,944)
  * train: `train/dataset/train_mutated_dataset.jsonl`
  * valid: `train/dataset/valid_mutated_dataset.jsonl`
  * test: `train/dataset/test_mutated_dataset.jsonl`

You can enrich any of these JSONL files with the specific CryptoLLM rule
numbers violated in each snippet using `tool/dataset_rule_mapper.py`:

```
python tool/dataset_rule_mapper.py \
    --input train/dataset/train_mutated_dataset.jsonl \
    --output train/dataset/train_mutated_dataset_rules.jsonl \
    --respect-label  # keep benign entries with an empty violated_rules list
```
The generated file will add a `violated_rules` array (rules 1–5) beside the
original fields for every record.

#### Quick example (already bundled)
1. Inspect the sample input at `tool/examples/rule_mapper_input.jsonl`.
2. Run the mapper with label awareness so benign entries keep an empty list:
   ```
   python tool/dataset_rule_mapper.py \
       --input tool/examples/rule_mapper_input.jsonl \
       --output tool/examples/rule_mapper_output.jsonl \
       --respect-label
   ```
3. Open the output to see which rules were detected:
   ```
   {"code": "Cipher.getInstance(\"DES/CBC/PKCS5Padding\");", "label": 1, "violated_rules": [1]}
   {"code": "byte[] key = new byte[]{1,2,3,4,5,6,7,8,9,0,1,2,3,4,5,6}; SecretKeySpec sk = new SecretKeySpec(key, \"AES\");", "label": 1, "violated_rules": [2]}
   {"code": "KeyPairGenerator kpg = KeyPairGenerator.getInstance(\"RSA\"); kpg.initialize(1024);", "label": 1, "violated_rules": [4]}
   {"code": "Cipher.getInstance(\"AES/CBC/PKCS5Padding\"); IvParameterSpec iv = new IvParameterSpec(new byte[]{0,1,2,3,4,5,6,7,8,9,0,1,2,3,4,5});", "label": 1, "violated_rules": [5]}
   {"code": "Cipher.getInstance(\"AES/CBC/PKCS5Padding\");", "label": 0, "violated_rules": []}
   ```

The sample demonstrates Rules 1, 2, 4, and 5 being flagged, while a benign
AES/CBC example (label 0) stays empty when `--respect-label` is used.

### Train and Test
* Train

You can change the dataset to suit the task you want to work on, in *--train_file* and *--valid_file* of `run_<model>.sh`.
```
cd train/<model>  # <model>: codebert, codegpt, codet5, electra
sh run_<model>.sh
```

* Test

You must enter the bin file path, which is the model output of train, in *--test_model* of `test_<model>.sh`.

You can change the dataset to suit the task you want to work on, in *--test_file* of `test_<model>.sh`.
```
sh test_<model>.sh
```


## How to Run
You can easily use CryptoLLM. To run CryptoLLM, do as follows:

1. You can change the parameters of `tool/run.sh` to suit your needs. If you run it with default settings, you will get results for the sample apk. The file is structured as follows:
```
python main.py \
    --f="../sample_apk" \  # The path to the target apk file folder
    --o="../sample_apk_result" \  # The path to output folder
    --p="./CryptoLLM_codet5.bin" \  # The path of trained model
    --m="codet5"  # The model type to use
```

2. Once the settings are complete, just run it.
```
cd tool
sh run.sh
```


## Output
You can see that the following results exist in the specified output folder. The result appears as *file path* -> *result*. An example is as follows:
```
com/example/brokencryptoabpscase4/BrokenCryptoABPSCase4.java -> b
com/example/ecbinsymmcryptocorrected/EcbInSymmCryptoCorrected.java -> b
com/example/insecureasymmetriccipherabicase2/InsecureAsymmetricCipherABICase2.java -> m
```


## Citation

```tex
@inproceedings{baek2024cryptollm,
  title={CryptoLLM: Harnessing the Power of LLMs to Detect Cryptographic API Misuse},
  author={Baek, Heewon and Lee, Minwook and Kim, Hyoungshick},
  booktitle={European Symposium on Research in Computer Security},
  pages={353--373},
  year={2024},
  organization={Springer}
}
```
