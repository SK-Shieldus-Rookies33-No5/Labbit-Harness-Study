# 로컬 XLM-RoBERTa 판정 비교

하네스 호스트에서 llama.cpp가 XLM-RoBERTa 인코더를 CPU로 실행한다. 하네스는 같은 호스트에서 사람이 라벨링한 증거의 클래스별 평균 벡터를 학습하고, 코사인 유사도가 가장 높은 클래스를 권고한다. 기존 엔진 보고서에 대해 별도로 실행하는 오프라인 기준 모델이다.

### 로컬 인코더

llama-server와 호환되는 XLMRobertaModel 인코더 GGUF가 필요하다. 원본이 masked-LM 체크포인트라면 Transformers의 AutoModel로 인코더를 저장한 뒤 llama.cpp의 convert_hf_to_gguf.py로 변환한다. 학습과 예측에 동일한 GGUF, 풀링, 별칭을 사용한다. 새 가중치에는 새 별칭을 부여하고 분류기를 다시 학습한다.

```sh
llama-server -m /path/to/xlm-roberta-base.gguf --alias xlm-r-base-v1 \
  --embedding --pooling cls --host 127.0.0.1 --port 8081 -ngl 0
```

### 학습과 판정

examples.json은 사람이 라벨링한 객체의 JSON 배열이다. 각 객체는 아래 형식이며 전체 데이터에 세 클래스가 모두 있어야 한다. 점검 항목 이름과 마스킹된 원문 인용을 실제 보고서와 같은 형식으로 넣는다.

```json
{"check":"security-headers","quotes":["Cache-Control: no-store"],"label":"PASS"}
```

```sh
uv run python -m base_harness.verdict_classifier fit examples.json --model xlm-r-base-v1 > profile.json
uv run python -m base_harness.verdict_classifier predict profile.json runs/example/run.report.json
```

predict는 반복 실행 엔진의 보고서에 있는 vulnerability 레코드별로 권고 판정과 근거 스냅샷 ID를 표준 출력에 기록한다. 레코드가 없는 보고서는 빈 결과를 반환한다. 필수 증거 누락, 출처 불일치, 확인할 수 없는 인용 및 동점은 REVIEW로 처리한다. 서버 오류나 컨텍스트 한도 초과는 명령 실패로 전달한다. 점수는 코사인 유사도다. 실제 자동 판정에 적용하기 전에는 학습에서 제외한 대상의 사람 판정과 비교해 잘못된 PASS 비율을 측정한다.
