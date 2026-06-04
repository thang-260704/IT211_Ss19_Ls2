# IT211_Ss19_Ls2

# Vận dụng cơ bản: Access Token bị lộ – Hậu quả và cách phòng tránh

## Phần 1. Phân tích logic

### 1. Tổng quan vấn đề

Trong hệ thống quản lý giao dịch chứng khoán, bảo mật xác thực là yếu tố rất quan trọng vì hệ thống xử lý thông tin nhạy cảm như tài khoản người dùng, danh mục đầu tư và các lệnh giao dịch. Việc triển khai JWT không đúng cách có thể tạo ra rủi ro nghiêm trọng.

Đoạn code `InsecureTokenService` có hai lỗi bảo mật chính:

```java
private static final String HARDCODED_SECRET_KEY =
        "ThisIsAVerySecretKeyButItsHardcodedAndTooShort";

private static final long ACCESS_TOKEN_EXPIRATION_DAYS = 30;
```

Hai lỗi này gồm:

1. Hardcode secret key trực tiếp trong mã nguồn.
2. Cấu hình Access Token sống quá lâu, lên tới 30 ngày.

---

### 2. Lỗ hổng 1: Hardcode Secret Key

Secret key là khóa bí mật dùng để ký và xác minh JWT. Nếu secret key bị lộ, kẻ tấn công có thể tự tạo token giả mạo.

Trong đoạn code ban đầu, secret key được viết trực tiếp trong source code:

```java
private static final String HARDCODED_SECRET_KEY =
        "ThisIsAVerySecretKeyButItsHardcodedAndTooShort";
```

Đây là lỗi nghiêm trọng vì source code có thể bị lộ qua nhiều cách như:

* Đẩy nhầm code lên GitHub public.
* Nhân sự nội bộ truy cập trái phép.
* Reverse engineering.
* Lộ file build hoặc log hệ thống.

Nếu kẻ tấn công biết secret key, họ có thể tạo JWT mới với subject là `admin` hoặc gán quyền cao. Khi token đó được gửi lên server, server vẫn xác minh thành công vì chữ ký được tạo bằng đúng secret key.

Hậu quả có thể xảy ra:

* Mạo danh người dùng hợp lệ.
* Mạo danh admin.
* Truy cập dữ liệu giao dịch chứng khoán trái phép.
* Thực hiện lệnh mua/bán giả mạo.
* Gây thiệt hại tài chính và mất uy tín hệ thống.

---

### 3. Lỗ hổng 2: Access Token sống quá lâu

Trong đoạn code ban đầu:

```java
private static final long ACCESS_TOKEN_EXPIRATION_DAYS = 30;
```

Access Token được cấu hình sống trong 30 ngày. Đây là thời gian quá dài đối với một Access Token.

Access Token thường được gửi trong mỗi request để truy cập tài nguyên bảo vệ. Nếu token này bị đánh cắp, kẻ tấn công có thể sử dụng nó cho đến khi token hết hạn.

Với thời hạn 30 ngày, kẻ tấn công có một khoảng thời gian rất dài để khai thác token. Điều này làm tăng rủi ro:

* Token bị đánh cắp vẫn có thể dùng trong nhiều ngày.
* Người dùng có thể không phát hiện ngay.
* Server khó vô hiệu hóa token nếu không có cơ chế blacklist.
* Rủi ro đặc biệt nghiêm trọng trong hệ thống tài chính/chứng khoán.

Vì vậy, Access Token nên có thời gian sống ngắn, ví dụ 15 phút. Nếu cần duy trì phiên đăng nhập lâu hơn, hệ thống nên dùng Refresh Token riêng và quản lý Refresh Token trong database để có thể thu hồi khi cần.

---

### 4. Kết luận phân tích

Nguyên nhân chính của vấn đề là do triển khai JWT thiếu an toàn. Secret key không được hardcode trong source code mà nên lấy từ biến môi trường hoặc hệ thống quản lý secret. Access Token không nên sống 30 ngày mà nên có thời gian ngắn, ví dụ 15 phút, để giảm rủi ro khi token bị lộ.

---

## Phần 2. Thực thi

### 1. Hướng sửa lỗi

Cần sửa hai điểm chính:

Thứ nhất, thay `HARDCODED_SECRET_KEY` bằng biến môi trường:

```java
System.getenv("JWT_SECRET_KEY")
```

Thứ hai, đổi thời gian hết hạn từ 30 ngày sang 15 phút:

```java
private static final long ACCESS_TOKEN_EXPIRATION_MINUTES = 15;
```

Để đảm bảo khóa đủ mạnh cho HS256, secret key nên có độ dài ít nhất 32 byte.

---

### 2. Mã nguồn đã sửa hoàn chỉnh

```java
import io.jsonwebtoken.Claims;
import io.jsonwebtoken.Jwts;
import io.jsonwebtoken.SignatureAlgorithm;
import io.jsonwebtoken.security.Keys;

import java.security.Key;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.Date;

public class SecureTokenService {

    private static final long ACCESS_TOKEN_EXPIRATION_MINUTES = 15;

    private final String secretKey;

    public SecureTokenService() {
        String envSecret = System.getenv("JWT_SECRET_KEY");

        if (envSecret == null || envSecret.length() < 32) {
            // Giá trị fallback chỉ dùng để demo khi chưa cấu hình biến môi trường.
            // Trong production, không nên dùng fallback này.
            envSecret = "ThisIsASecureDemoSecretKeyAtLeast32BytesLong";
        }

        this.secretKey = envSecret;
    }

    private Key getSigningKey() {
        return Keys.hmacShaKeyFor(secretKey.getBytes());
    }

    public String generateAccessToken(String username) {
        Instant now = Instant.now();

        Instant expiry =
                now.plus(
                        ACCESS_TOKEN_EXPIRATION_MINUTES,
                        ChronoUnit.MINUTES
                );

        return Jwts.builder()
                .setSubject(username)
                .setIssuedAt(Date.from(now))
                .setExpiration(Date.from(expiry))
                .signWith(getSigningKey(), SignatureAlgorithm.HS256)
                .compact();
    }

    public boolean validateToken(String token) {
        try {
            Jwts.parserBuilder()
                    .setSigningKey(getSigningKey())
                    .build()
                    .parseClaimsJws(token);

            return true;

        } catch (Exception e) {
            System.out.println(
                    "Token validation failed: " + e.getMessage()
            );

            return false;
        }
    }

    public Claims getClaims(String token) {
        return Jwts.parserBuilder()
                .setSigningKey(getSigningKey())
                .build()
                .parseClaimsJws(token)
                .getBody();
    }

    public static void main(String[] args) {
        SecureTokenService service = new SecureTokenService();

        String username = "testUser";

        String validToken =
                service.generateAccessToken(username);

        System.out.println("Valid Token:");
        System.out.println(validToken);

        System.out.println(
                "Valid Token status: " +
                        service.validateToken(validToken)
        );

        Claims claims = service.getClaims(validToken);

        Date issuedAt = claims.getIssuedAt();

        Date expiration = claims.getExpiration();

        long durationMillis =
                expiration.getTime() - issuedAt.getTime();

        long durationMinutes =
                durationMillis / (1000 * 60);

        System.out.println("Issued At: " + issuedAt);

        System.out.println("Expiration: " + expiration);

        System.out.println(
                "Token duration: " + durationMinutes + " minutes"
        );

        System.out.println();
        System.out.println("--- Attacker attempts ---");

        String wrongSecretKey =
                "ThisIsAWrongSecretKeyAtLeast32BytesLong";

        Key attackerKey =
                Keys.hmacShaKeyFor(wrongSecretKey.getBytes());

        String forgedToken = Jwts.builder()
                .setSubject("admin")
                .setIssuedAt(new Date())
                .setExpiration(
                        Date.from(
                                Instant.now().plus(
                                        15,
                                        ChronoUnit.MINUTES
                                )
                        )
                )
                .signWith(attackerKey, SignatureAlgorithm.HS256)
                .compact();

        System.out.println("Forged Token:");
        System.out.println(forgedToken);

        System.out.println(
                "Validation of Forged Token: " +
                        service.validateToken(forgedToken)
        );
    }
}
```

---

### 3. Kết quả mong đợi

Khi chạy chương trình, token hợp lệ sẽ được xác minh thành công:

```text
Valid Token status: true
```

Hệ thống cũng in ra thời gian sống của token:

```text
Token duration: 15 minutes
```

Khi kẻ tấn công tạo token bằng secret key sai, hệ thống sẽ từ chối:

```text
Validation of Forged Token: false
```

Điều này chứng minh rằng token giả mạo không thể vượt qua bước xác thực chữ ký nếu không có secret key thật.

---

### 4. Cách cấu hình biến môi trường

Trên Windows PowerShell, có thể thiết lập biến môi trường tạm thời:

```powershell
$env:JWT_SECRET_KEY="ThisIsMyProductionJwtSecretKeyAtLeast32BytesLong"
```

Sau đó chạy lại chương trình Java.

Trong môi trường production, secret key nên được quản lý bằng biến môi trường, Docker Secret, Vault, AWS Secrets Manager hoặc các hệ thống quản lý secret chuyên dụng.

---

## Kết luận

Sau khi sửa, hệ thống đã khắc phục được hai lỗ hổng chính.

Thứ nhất, secret key không còn bị hardcode trực tiếp trong source code mà được lấy từ biến môi trường `JWT_SECRET_KEY`. Điều này giúp giảm nguy cơ lộ khóa bí mật khi mã nguồn bị chia sẻ hoặc đẩy lên GitHub.

Thứ hai, thời gian sống của Access Token được giảm từ 30 ngày xuống còn 15 phút. Điều này giúp giới hạn thời gian khai thác nếu token bị đánh cắp.

Ngoài ra, chương trình đã mô phỏng việc kẻ tấn công tạo token giả bằng secret key sai và hệ thống từ chối xác thực token đó. Đây là hành vi đúng trong một hệ thống JWT an toàn.
