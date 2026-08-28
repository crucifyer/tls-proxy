# tls-proxy

TLS 1.3, HTTP/2 를 지원하지 않는 구형 시스템이 TLS 1.3 이상만 허용하는 서버와
통신할 수 있도록 해주는 로컬 TLS 종료(termination) 프록시입니다.

## 동작 원리

```
[구형 PHP curl]  --TLS 1.0~1.2-->  [tls-proxy]  --TLS 1.3 (최신 Go 스택)-->  [목적지 서버]
```

1. curl이 `CONNECT target:443` 요청을 프록시로 보냅니다.
2. 프록시는 `200 Connection Established`로 응답한 뒤,
   - 클라이언트와는 **자체 발급한 인증서**로 TLS 1.0~1.2 범위의 TLS 핸드셰이크를 직접 수행하고 (MITM 종료),
   - 동시에 목적지 서버와는 Go의 최신 TLS 스택(TLS 1.3 포함)으로 별도 연결을 맺습니다.
3. 두 연결 사이에서 복호화된 평문 데이터를 그대로 릴레이합니다.

즉, 목적지 서버가 TLS 1.3만 허용해도 구형 curl은 이를 전혀 신경 쓸 필요가 없습니다.

## 빌드 및 실행

```bash
make docker-build
./tls-proxy -addr 127.0.0.1:10000
```

최초 실행 시 `ca.crt` / `ca.key`가 현재 디렉터리에 자동 생성됩니다.


## ⚠️ 인증서 검증 관련 (중요)

이 프록시는 구조적으로 MITM입니다. curl 쪽의 TLS 인증서 검증을 통과시키려면
아래 중 하나가 필요합니다.

1. **권장**: 프록시가 생성한 `ca.crt`를 구형 시스템의 CA 신뢰 저장소에 등록
   (`CURLOPT_CAINFO`에 `ca.crt` 경로 지정, 또는 시스템 CA 번들에 추가).
2. **테스트/사설망 한정**: 검증을 비활성화
   ```php
   curl_setopt($ch, CURLOPT_SSL_VERIFYPEER, false);
   curl_setopt($ch, CURLOPT_SSL_VERIFYHOST, false);
   ```
   외부 공인망 트래픽에는 보안상 권장하지 않습니다.

## 지원 프로토콜

- **HTTPS** (`CONNECT`): 위에서 설명한 TLS 종료 방식으로 동작합니다.
- **HTTP** (평문): curl이 `http://` URL에 프록시를 사용하면 CONNECT 없이 절대경로 요청을
  그대로 보냅니다. 이 경우 프록시는 일반 포워딩 프록시로 동작하여 (TLS 관여 없이) 요청/응답을
  그대로 릴레이합니다.

## 제한 사항

- 호스트별 인증서는 프로세스 메모리에 캐싱되며 재시작 시 재발급됩니다.
- 인바운드(클라이언트-프록시) TLS는 `TLS 1.0~1.2`로 제한하여 구형 스택과의 호환성을 확보했습니다.
  필요 시 `main.go`의 `MinVersion`/`MaxVersion` 값을 조정하세요.
