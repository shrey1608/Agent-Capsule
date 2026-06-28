package dev.agentcapsule;

import java.lang.reflect.Constructor;
import java.lang.reflect.RecordComponent;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Base64;
import java.util.Comparator;
import java.util.HashSet;
import java.util.IdentityHashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import javax.crypto.Cipher;
import javax.crypto.Mac;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.SecretKeySpec;

public final class Capsule {
    private static final ThreadLocal<RunContext> CURRENT_RUN = new ThreadLocal<>();
    private static final SecureRandom SECURE_RANDOM = new SecureRandom();

    private final String mode;
    private final Policy policy;
    private final String agentName;
    private final String agentVersion;
    private final String traceDir;
    private RunContext lastRun;

    private Capsule(Builder builder) {
        this.mode = builder.mode;
        this.policy = builder.policy;
        this.agentName = builder.agentName;
        this.agentVersion = builder.agentVersion;
        this.traceDir = builder.traceDir;
    }

    public static Builder builder() {
        return new Builder();
    }

    public <T> T run(String name, ThrowingSupplier<T> body) throws Exception {
        String suffix = randomSuffix();
        RunContext context = new RunContext(
                "run_" + safeId(name) + "_" + suffix,
                "trc_" + safeId(name) + "_" + suffix,
                Instant.now().toString()
        );
        lastRun = context;
        CURRENT_RUN.set(context);
        try {
            return body.get();
        } finally {
            CURRENT_RUN.remove();
            writeTraceStoreIfConfigured(context);
        }
    }

    public <T> ThrowingSupplier<T> propagate(ThrowingSupplier<T> body) {
        RunContext captured = CURRENT_RUN.get();
        return () -> {
            RunContext previous = CURRENT_RUN.get();
            if (captured != null) {
                CURRENT_RUN.set(captured);
            }
            try {
                return body.get();
            } finally {
                if (previous == null) {
                    CURRENT_RUN.remove();
                } else {
                    CURRENT_RUN.set(previous);
                }
            }
        };
    }

    public <T, R> ThrowingFunction<T, R> interceptModel(String componentName, Destination destination, ThrowingFunction<T, R> call) {
        return intercept("model_call", componentName, destination, call);
    }

    public <T, R> ThrowingFunction<T, R> interceptHttp(String componentName, Destination destination, ThrowingFunction<T, R> call) {
        return intercept("tool_call", componentName, destination, call);
    }

    public <T, R> ThrowingFunction<T, R> wrapTool(String componentName, Destination destination, ThrowingFunction<T, R> call) {
        return intercept("tool_call", componentName, destination, call);
    }

    public Trace trace() {
        if (lastRun == null) {
            throw new IllegalStateException("no run has completed");
        }
        return new Trace(
                1,
                lastRun.traceId,
                lastRun.runId,
                agentName,
                agentVersion,
                mode,
                "java",
                Runtime.version().toString(),
                "0.1.0",
                lastRun.createdAt,
                List.copyOf(lastRun.spans),
                new ArrayList<>(lastRun.destinations.values())
        );
    }

    public Path writeTraceStore(String traceDir) throws Exception {
        if (lastRun == null) {
            throw new IllegalStateException("no run has completed");
        }
        String selectedTraceDir = traceDir == null || traceDir.isBlank() ? configuredTraceDir() : traceDir;
        if (selectedTraceDir == null || selectedTraceDir.isBlank()) {
            throw new IllegalArgumentException("traceDir is required to write a local Agent Capsule trace store");
        }
        return writeTraceStore(Path.of(selectedTraceDir), trace(), lastRun.payloads);
    }

    private <T, R> ThrowingFunction<T, R> intercept(String componentType, String componentName, Destination destination, ThrowingFunction<T, R> call) {
        return payload -> {
            RunContext context = CURRENT_RUN.get();
            if (context == null) {
                throw new IllegalStateException("Agent Capsule operation requires an active run context");
            }
            List<String> dataClasses = FieldClassifier.classify(payload);
            PolicyDecision decision = PolicyEngine.evaluate(policy, destination.id(), destination.risk(), dataClasses, dataClasses, mode);
            String status = "ok";
            Object guardedPayload = payload;
            List<String> markers = new ArrayList<>();
            String start = Instant.now().toString();
            try {
                if (!"observe".equals(mode) && "block".equals(decision.action())) {
                    status = "blocked";
                    throw new CapsuleGuardException(decision.reason());
                }
                if (!"observe".equals(mode) && "require_approval".equals(decision.action())) {
                    status = "approval_required";
                    throw new CapsuleGuardException(decision.reason());
                }
                if (!"observe".equals(mode) && "redact".equals(decision.action())) {
                    status = "redacted";
                    guardedPayload = transformGuardPayload(payload, decision.fields(), "redact");
                    markers.addAll(decision.fields().stream().map(field -> "redact:" + field).toList());
                }
                if (!"observe".equals(mode) && "allow_fields".equals(decision.action())) {
                    guardedPayload = transformGuardPayload(payload, decision.fields(), "allow_fields");
                    markers.addAll(decision.fields().stream().map(field -> "allow_fields:" + field).toList());
                }
                return call.apply((T) guardedPayload);
            } catch (Exception ex) {
                if ("ok".equals(status) || "redacted".equals(status)) {
                    status = "error";
                }
                throw ex;
            } finally {
                boolean declared = policy.destinations().containsKey(destination.id());
                Policy.DestinationRule rule = policy.destinations().get(destination.id());
                context.destinations.put(destination.id(), new DestinationTrace(
                        destination.id(),
                        destination.type(),
                        destination.domain(),
                        destination.provider(),
                        destination.environment(),
                        destination.risk(),
                        declared,
                        rule == null ? List.of() : rule.allowedData(),
                        dataClasses
                ));
                String spanId = "spn_" + UUID.randomUUID().toString().replace("-", "");
                String payloadHash = contentHash(payload);
                context.payloads.add(new PayloadStoreRecord(
                        spanId + "-input",
                        context.traceId,
                        context.runId,
                        spanId,
                        "input",
                        payloadHash,
                        "payloads/" + context.traceId + "/" + spanId + "-input.enc",
                        payload
                ));
                context.spans.add(new Span(
                        spanId,
                        null,
                        componentType,
                        componentName,
                        start,
                        Instant.now().toString(),
                        status,
                        jsonValue(payload).getBytes(StandardCharsets.UTF_8).length,
                        null,
                        payloadHash,
                        dataClasses,
                        destination.id(),
                        decision,
                        null,
                        markers
                ));
            }
        };
    }

    public static final class Builder {
        private String mode = "observe";
        private Policy policy = Policy.restrictivePolicy();
        private String agentName = "agent";
        private String agentVersion = "0.1.0";
        private String traceDir;

        public Builder mode(String mode) {
            this.mode = mode;
            return this;
        }

        public Builder policy(Policy policy) {
            this.policy = policy;
            return this;
        }

        public Builder agentName(String agentName) {
            this.agentName = agentName;
            return this;
        }

        public Builder agentVersion(String agentVersion) {
            this.agentVersion = agentVersion;
            return this;
        }

        public Builder traceDir(String traceDir) {
            this.traceDir = traceDir;
            return this;
        }

        public Capsule build() {
            return new Capsule(this);
        }
    }

    public record PayloadIndexRecord(
            String payloadId,
            String traceId,
            String runId,
            String spanId,
            String kind,
            String contentHash,
            String path
    ) {
    }

    private record PayloadStoreRecord(
            String payloadId,
            String traceId,
            String runId,
            String spanId,
            String kind,
            String contentHash,
            String path,
            Object payload
    ) {
        PayloadIndexRecord toIndexRecord() {
            return new PayloadIndexRecord(payloadId, traceId, runId, spanId, kind, contentHash, path);
        }
    }

    private record RunContext(String runId, String traceId, String createdAt, List<Span> spans, Map<String, DestinationTrace> destinations, List<PayloadStoreRecord> payloads) {
        private RunContext(String runId, String traceId, String createdAt) {
            this(runId, traceId, createdAt, new ArrayList<>(), new LinkedHashMap<>(), new ArrayList<>());
        }
    }

    public record Span(
            String spanId,
            String parentSpanId,
            String componentType,
            String componentName,
            String startTime,
            String endTime,
            String status,
            int payloadSizeBytes,
            Integer tokenCount,
            String contentHash,
            List<String> dataClasses,
            String destinationId,
            PolicyDecision policyDecision,
            Object errorSummary,
            List<String> redactionMarkers
    ) {
    }

    public record DestinationTrace(
            String id,
            String type,
            String domain,
            String provider,
            String environment,
            String risk,
            boolean declaredInPolicy,
            List<String> allowedDataClasses,
            List<String> observedDataClasses
    ) {
    }

    public record Trace(
            int traceSchemaVersion,
            String traceId,
            String runId,
            String agentName,
            String agentVersion,
            String mode,
            String language,
            String runtimeVersion,
            String sdkVersion,
            String createdAt,
            List<Span> spans,
            List<DestinationTrace> destinations
    ) {
    }

    public interface ThrowingFunction<T, R> {
        R apply(T value) throws Exception;
    }

    public interface ThrowingSupplier<T> {
        T get() throws Exception;
    }

    public static final class CapsuleGuardException extends RuntimeException {
        public CapsuleGuardException(String message) {
            super(message);
        }
    }

    private static String safeId(String value) {
        String slug = value.toLowerCase().replaceAll("[^a-z0-9_-]+", "_").replaceAll("^_+|_+$", "");
        return slug.isBlank() ? UUID.randomUUID().toString().replace("-", "") : slug;
    }

    private void writeTraceStoreIfConfigured(RunContext context) throws Exception {
        String selectedTraceDir = configuredTraceDir();
        if (selectedTraceDir == null || selectedTraceDir.isBlank()) {
            return;
        }
        writeTraceStore(Path.of(selectedTraceDir), trace(), context.payloads);
    }

    private String configuredTraceDir() {
        if (traceDir != null && !traceDir.isBlank()) {
            return traceDir;
        }
        return System.getenv("AGENT_CAPSULE_TRACE_DIR");
    }

    private static Path writeTraceStore(Path traceDir, Trace trace, List<PayloadStoreRecord> payloads) throws Exception {
        Path metadataPath = traceDir.resolve("metadata").resolve(trace.traceId() + ".json");
        Path indexPath = traceDir.resolve("payload-index").resolve(trace.traceId() + ".json");
        Files.createDirectories(metadataPath.getParent());
        Files.createDirectories(indexPath.getParent());

        byte[] key = loadOrCreateFernetKey(traceDir);
        List<PayloadIndexRecord> payloadIndex = new ArrayList<>();
        for (PayloadStoreRecord payload : payloads) {
            payloadIndex.add(payload.toIndexRecord());
            Path payloadPath = traceDir.resolve(payload.path());
            Files.createDirectories(payloadPath.getParent());
            Files.write(payloadPath, encryptPayloadSidecar(key, trace, payload));
        }
        Files.writeString(metadataPath, jsonValue(traceToMap(trace)) + "\n", StandardCharsets.UTF_8);
        Files.writeString(indexPath, jsonValue(payloadIndex.stream().map(Capsule::payloadIndexToMap).toList()) + "\n", StandardCharsets.UTF_8);
        return metadataPath;
    }

    private static byte[] loadOrCreateFernetKey(Path traceDir) throws Exception {
        String envKey = System.getenv("AGENT_CAPSULE_TRACE_KEY");
        if (envKey != null && !envKey.isBlank()) {
            return decodeFernetKey(envKey.trim());
        }
        Path keyPath = traceDir.resolve("keys").resolve("local.key");
        if (Files.exists(keyPath)) {
            return decodeFernetKey(Files.readString(keyPath, StandardCharsets.UTF_8).trim());
        }
        Files.createDirectories(keyPath.getParent());
        byte[] key = new byte[32];
        SECURE_RANDOM.nextBytes(key);
        Files.writeString(keyPath, Base64.getUrlEncoder().encodeToString(key) + "\n", StandardCharsets.UTF_8);
        return key;
    }

    private static byte[] decodeFernetKey(String value) {
        byte[] key = Base64.getUrlDecoder().decode(value);
        if (key.length != 32) {
            throw new IllegalArgumentException("AGENT_CAPSULE_TRACE_KEY must be a url-safe base64 encoded 32-byte Fernet key");
        }
        return key;
    }

    private static byte[] encryptPayloadSidecar(byte[] key, Trace trace, PayloadStoreRecord record) throws GeneralSecurityException {
        byte[] signingKey = java.util.Arrays.copyOfRange(key, 0, 16);
        byte[] encryptionKey = java.util.Arrays.copyOfRange(key, 16, 32);
        byte[] iv = new byte[16];
        SECURE_RANDOM.nextBytes(iv);
        Map<String, Object> plaintext = new LinkedHashMap<>();
        plaintext.put("payload_schema_version", 1);
        plaintext.put("trace_id", trace.traceId());
        plaintext.put("run_id", trace.runId());
        plaintext.put("span_id", record.spanId());
        plaintext.put("kind", record.kind());
        plaintext.put("content_hash", record.contentHash());
        plaintext.put("payload", normalizeValue(record.payload()));

        Cipher cipher = Cipher.getInstance("AES/CBC/PKCS5Padding");
        cipher.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(encryptionKey, "AES"), new IvParameterSpec(iv));
        byte[] ciphertext = cipher.doFinal(jsonValue(plaintext).getBytes(StandardCharsets.UTF_8));
        byte[] header = ByteBuffer.allocate(9).put((byte) 0x80).putLong(Instant.now().getEpochSecond()).array();
        byte[] body = new byte[header.length + iv.length + ciphertext.length];
        System.arraycopy(header, 0, body, 0, header.length);
        System.arraycopy(iv, 0, body, header.length, iv.length);
        System.arraycopy(ciphertext, 0, body, header.length + iv.length, ciphertext.length);
        Mac mac = Mac.getInstance("HmacSHA256");
        mac.init(new SecretKeySpec(signingKey, "HmacSHA256"));
        byte[] signature = mac.doFinal(body);
        byte[] token = new byte[body.length + signature.length];
        System.arraycopy(body, 0, token, 0, body.length);
        System.arraycopy(signature, 0, token, body.length, signature.length);
        return Base64.getUrlEncoder().encode(token);
    }

    private static Map<String, Object> traceToMap(Trace trace) {
        Map<String, Object> output = new LinkedHashMap<>();
        output.put("trace_schema_version", trace.traceSchemaVersion());
        output.put("trace_id", trace.traceId());
        output.put("run_id", trace.runId());
        output.put("agent", Map.of("name", trace.agentName(), "version", trace.agentVersion()));
        output.put("mode", trace.mode());
        output.put("language", trace.language());
        output.put("runtime_version", trace.runtimeVersion());
        output.put("sdk_version", trace.sdkVersion());
        output.put("created_at", trace.createdAt());
        output.put("spans", trace.spans().stream().map(Capsule::spanToMap).toList());
        output.put("destinations", trace.destinations().stream()
                .sorted(Comparator.comparing(DestinationTrace::id))
                .map(Capsule::destinationToMap)
                .toList());
        return output;
    }

    private static Map<String, Object> spanToMap(Span span) {
        Map<String, Object> output = new LinkedHashMap<>();
        output.put("span_id", span.spanId());
        output.put("parent_span_id", span.parentSpanId());
        output.put("component_type", span.componentType());
        output.put("component_name", span.componentName());
        output.put("start_time", span.startTime());
        output.put("end_time", span.endTime());
        output.put("status", span.status());
        output.put("payload_size_bytes", span.payloadSizeBytes());
        output.put("token_count", span.tokenCount());
        output.put("content_hash", span.contentHash());
        output.put("data_classes", span.dataClasses());
        output.put("destination_id", span.destinationId());
        output.put("policy_decision", policyDecisionToMap(span.policyDecision()));
        output.put("error_summary", span.errorSummary());
        output.put("redaction_markers", span.redactionMarkers());
        return output;
    }

    private static Map<String, Object> policyDecisionToMap(PolicyDecision decision) {
        Map<String, Object> output = new LinkedHashMap<>();
        output.put("action", decision.action());
        output.put("reason", decision.reason());
        output.put("policy_version", decision.policyVersion());
        output.put("fields", decision.fields());
        return output;
    }

    private static Map<String, Object> destinationToMap(DestinationTrace destination) {
        Map<String, Object> output = new LinkedHashMap<>();
        output.put("id", destination.id());
        output.put("type", destination.type());
        output.put("domain", destination.domain());
        output.put("provider", destination.provider());
        output.put("environment", destination.environment());
        output.put("risk", destination.risk());
        output.put("declared_in_policy", destination.declaredInPolicy());
        output.put("allowed_data_classes", destination.allowedDataClasses());
        output.put("observed_data_classes", destination.observedDataClasses());
        return output;
    }

    private static Map<String, Object> payloadIndexToMap(PayloadIndexRecord record) {
        Map<String, Object> output = new LinkedHashMap<>();
        output.put("payload_id", record.payloadId());
        output.put("trace_id", record.traceId());
        output.put("run_id", record.runId());
        output.put("span_id", record.spanId());
        output.put("kind", record.kind());
        output.put("content_hash", record.contentHash());
        output.put("path", record.path());
        return output;
    }

    private static Object transformGuardPayload(Object payload, List<String> fields, String action) {
        Object transformed = "redact".equals(action)
                ? redactValue(payload, new HashSet<>(fields), "")
                : allowFieldsValue(payload, new HashSet<>(fields), "");
        if (!isCompatibleGuardTransform(payload, transformed)) {
            throw new CapsuleGuardException("policy " + action + " requires a transformable Map, List, or record payload");
        }
        return transformed;
    }

    private static boolean isCompatibleGuardTransform(Object original, Object transformed) {
        if (original == null || transformed == null) {
            return true;
        }
        if (original instanceof Map<?, ?> && transformed instanceof Map<?, ?>) {
            return true;
        }
        if (original instanceof List<?> && transformed instanceof List<?>) {
            return true;
        }
        return original.getClass().isInstance(transformed);
    }

    private static Object redactValue(Object value, Set<String> selected, String fieldName) {
        String fieldClass = dataClassForField(fieldName);
        if (!fieldName.isBlank() && (selected.contains(fieldName) || (fieldClass != null && selected.contains(fieldClass)))) {
            return "[redacted:" + (fieldClass == null ? fieldName : fieldClass) + "]";
        }
        if (value instanceof Map<?, ?> map) {
            Map<String, Object> output = new LinkedHashMap<>();
            for (Map.Entry<?, ?> entry : map.entrySet()) {
                String key = String.valueOf(entry.getKey());
                output.put(key, redactValue(entry.getValue(), selected, key));
            }
            return output;
        }
        if (value instanceof List<?> list) {
            return list.stream().map(item -> redactValue(item, selected, "")).toList();
        }
        if (value != null && value.getClass().isRecord()) {
            return transformRecord(value, (component, child) -> redactValue(child, selected, component));
        }
        return value;
    }

    private static Object allowFieldsValue(Object value, Set<String> selected, String fieldName) {
        String fieldClass = dataClassForField(fieldName);
        if (!fieldName.isBlank() && fieldClass != null && !selected.contains(fieldName) && !selected.contains(fieldClass)) {
            return "[redacted:allow_fields]";
        }
        if (value instanceof Map<?, ?> map) {
            Map<String, Object> output = new LinkedHashMap<>();
            for (Map.Entry<?, ?> entry : map.entrySet()) {
                String key = String.valueOf(entry.getKey());
                String keyClass = dataClassForField(key);
                if (keyClass != null && !selected.contains(key) && !selected.contains(keyClass)) {
                    continue;
                }
                output.put(key, allowFieldsValue(entry.getValue(), selected, key));
            }
            return output;
        }
        if (value instanceof List<?> list) {
            return list.stream().map(item -> allowFieldsValue(item, selected, "")).toList();
        }
        if (value != null && value.getClass().isRecord()) {
            return transformRecord(value, (component, child) -> allowFieldsValue(child, selected, component));
        }
        return value;
    }

    private static Object transformRecord(Object value, RecordTransformer transformer) {
        try {
            RecordComponent[] components = value.getClass().getRecordComponents();
            Class<?>[] types = new Class<?>[components.length];
            Object[] args = new Object[components.length];
            for (int i = 0; i < components.length; i++) {
                types[i] = components[i].getType();
                args[i] = transformer.apply(components[i].getName(), components[i].getAccessor().invoke(value));
            }
            Constructor<?> constructor = value.getClass().getDeclaredConstructor(types);
            constructor.setAccessible(true);
            return constructor.newInstance(args);
        } catch (ReflectiveOperationException exc) {
            throw new CapsuleGuardException("record payload could not be transformed safely");
        }
    }

    private interface RecordTransformer {
        Object apply(String componentName, Object value);
    }

    private static String dataClassForField(String fieldName) {
        return switch (fieldName == null ? "" : fieldName.toLowerCase()) {
            case "account_id" -> "account_id";
            case "account_notes", "notes", "claim_notes" -> "account_notes";
            case "api_key" -> "secrets";
            case "customer_id" -> "customer_identifier";
            case "document" -> "document_text";
            case "email" -> "email";
            case "medical_information" -> "medical_information";
            case "policy_number" -> "policy_number";
            case "prompt" -> "prompt_content";
            case "support_tier", "supporttier" -> "support_tier";
            case "user_id" -> "user_identifier";
            default -> null;
        };
    }

    private static String contentHash(Object value) {
        return sha256(jsonValue(normalizeValue(value)));
    }

    private static Object normalizeValue(Object value) {
        return normalizeValue(value, new IdentityHashMap<>());
    }

    private static Object normalizeValue(Object value, IdentityHashMap<Object, Boolean> seen) {
        if (value == null || value instanceof String || value instanceof Number || value instanceof Boolean) {
            return value;
        }
        if (seen.put(value, Boolean.TRUE) != null) {
            return "[redacted:recursive]";
        }
        if (value instanceof Map<?, ?> map) {
            Map<String, Object> output = new LinkedHashMap<>();
            map.entrySet().stream()
                    .sorted(Comparator.comparing(entry -> String.valueOf(entry.getKey())))
                    .forEach(entry -> output.put(String.valueOf(entry.getKey()), normalizeValue(entry.getValue(), seen)));
            return output;
        }
        if (value instanceof Iterable<?> iterable) {
            List<Object> output = new ArrayList<>();
            for (Object item : iterable) {
                output.add(normalizeValue(item, seen));
            }
            return output;
        }
        if (value.getClass().isRecord()) {
            Map<String, Object> output = new LinkedHashMap<>();
            for (RecordComponent component : value.getClass().getRecordComponents()) {
                try {
                    output.put(component.getName(), normalizeValue(component.getAccessor().invoke(value), seen));
                } catch (ReflectiveOperationException ignored) {
                    output.put(component.getName(), "[redacted:inaccessible]");
                }
            }
            return output;
        }
        return String.valueOf(value);
    }

    private static String jsonValue(Object value) {
        StringBuilder builder = new StringBuilder();
        appendJson(builder, value);
        return builder.toString();
    }

    private static void appendJson(StringBuilder builder, Object value) {
        if (value == null) {
            builder.append("null");
        } else if (value instanceof String string) {
            builder.append('"').append(escapeJson(string)).append('"');
        } else if (value instanceof Number || value instanceof Boolean) {
            builder.append(value);
        } else if (value instanceof Map<?, ?> map) {
            builder.append('{');
            boolean first = true;
            for (Map.Entry<?, ?> entry : map.entrySet()) {
                if (!first) {
                    builder.append(',');
                }
                first = false;
                builder.append('"').append(escapeJson(String.valueOf(entry.getKey()))).append("\":");
                appendJson(builder, entry.getValue());
            }
            builder.append('}');
        } else if (value instanceof Iterable<?> iterable) {
            builder.append('[');
            boolean first = true;
            for (Object item : iterable) {
                if (!first) {
                    builder.append(',');
                }
                first = false;
                appendJson(builder, item);
            }
            builder.append(']');
        } else {
            appendJson(builder, normalizeValue(value));
        }
    }

    private static String escapeJson(String value) {
        StringBuilder builder = new StringBuilder();
        for (int index = 0; index < value.length(); index++) {
            char c = value.charAt(index);
            switch (c) {
                case '"' -> builder.append("\\\"");
                case '\\' -> builder.append("\\\\");
                case '\b' -> builder.append("\\b");
                case '\f' -> builder.append("\\f");
                case '\n' -> builder.append("\\n");
                case '\r' -> builder.append("\\r");
                case '\t' -> builder.append("\\t");
                default -> {
                    if (c < 0x20) {
                        builder.append(String.format("\\u%04x", (int) c));
                    } else {
                        builder.append(c);
                    }
                }
            }
        }
        return builder.toString();
    }

    private static String sha256(String value) {
        try {
            byte[] digest = MessageDigest.getInstance("SHA-256").digest(value.getBytes(StandardCharsets.UTF_8));
            StringBuilder builder = new StringBuilder("sha256:");
            for (byte b : digest) {
                builder.append(String.format("%02x", b));
            }
            return builder.toString();
        } catch (NoSuchAlgorithmException exc) {
            throw new IllegalStateException("SHA-256 is unavailable", exc);
        }
    }

    private static String randomSuffix() {
        return UUID.randomUUID().toString().replace("-", "").substring(0, 12);
    }
}
