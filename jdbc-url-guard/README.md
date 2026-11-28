# JDBC URL 安全校验模块（jdbc-url-guard）

数据分析平台允许业务人员自助添加数据源（MySQL / PostgreSQL / H2）。本模块在平台把用户提交的连接地址交给 `DriverManager` **之前**做安全解析与校验，拦截已知的 JDBC URL 攻击面，同时保留正常用户需要的超时、字符集、证书等参数。

## 威胁模型

| 驱动 | 攻击方式 | 危险参数 |
|---|---|---|
| MySQL (Connector/J) | 连到攻击者的假 MySQL 服务器，驱动反序列化返回的恶意数据（RCE） | `autoDeserialize` + `queryInterceptors` / `statementInterceptors` |
| MySQL | 连接时执行语句、读平台本地文件、加载任意类 | `initStmt`、`allowMultiQueries`、`allowLoadLocalInfile`、`allowUrlInLocalInfile`、`socketFactory`、`authenticationPlugins`、`connectionLifecycleInterceptors`、`logger` 等 |
| PostgreSQL (pgjdbc) | 实例化任意类并传入攻击者控制的构造参数（如 Spring `ClassPathXmlApplicationContext` 加载远程 XML → RCE） | `socketFactory` + `socketFactoryArg`、`sslfactory` |
| PostgreSQL | 任意文件写 | `loggerFile` + `loggerLevel` |
| H2 | 建连时执行脚本 / Java 代码（RCE） | `INIT=RUNSCRIPT FROM 'http://...'`、`INIT=CREATE ALIAS ... AS '<java>'` |

## 核心设计：消除"平台解析"与"驱动解析"的差异

攻击者绕过黑名单的本质，是让**危险参数在驱动眼里存在、在过滤器眼里不存在**。本模块对每个差异点的处理：

1. **按驱动自己的语法拆解**，不用通用 URI 解析器
   - MySQL：`jdbc:mysql://`、`jdbc:mysql:loadbalance://`、`jdbc:mysql:replication://`、`jdbc:mysql+srv://`，逗号分隔多主机；
   - PostgreSQL：`jdbc:postgresql://host/db?k=v` 与无主机形式 `jdbc:postgresql:db?k=v`；
   - H2：`jdbc:h2:mem:|file:|tcp://|ssl://|zip:` + `;KEY=value` 设置段。
   - 不匹配任何已知形态的 URL 一律拒绝（fail closed），绝不"尽力解析后放行"。

2. **大小写**：H2 的设置名大小写不敏感（`init` 与 `INIT` 等效），各驱动版本对属性名大小写处理也有差异。所有黑名单比较一律大小写折叠，宁可误伤不可漏放。

3. **编码**：pgjdbc 会对查询参数名做 URL 解码，`%73ocketFactory=...` 解码后就是 `socketFactory`。校验时对每个 key 同时检查**原始形式、百分号解码形式、解码后去空白形式**三种拼写，任一命中黑名单即拒绝。解码器是手写的（只解 `%XX`，不把 `+` 当空格），与驱动行为对齐，避免 `URLDecoder` 引入新的差异。

4. **重复参数**：不同驱动对重复 key 有"先出现生效"和"后出现生效"两种行为，`autoDeserialize=false&autoDeserialize=true` 总有一个方向能绕过只查一次的过滤器。默认策略下**重复 key 直接拒绝**（正常用户没有写重复参数的合理需求）。

5. **属性藏进主机段**：MySQL 支持 `jdbc:mysql://address=(host=x)(port=3306)(autoDeserialize=true)/db`，把整个连接属性塞进 authority，只查 query string 的过滤器完全看不到。本模块直接拒绝含 `(`、`)`、`=`、`@`、`%`、空白的主机条目。

6. **属性对象通道**：平台常用 `DriverManager.getConnection(url, props)`，`props` 里的属性和 URL 里的对驱动是等效的。`validate(url, properties)` 对两个通道应用同一套规则，并拒绝非字符串键值。

7. **结构性约束**：拒绝控制字符、空主机、非法端口、空属性段（`a=1&&b=2`）、超长 URL——凡是驱动可能"容错恢复"而过滤器可能解析不了的形态，一律拒绝。

## 使用方式

```java
// 默认策略（黑名单模式：拦截已知危险参数，其余放行）
ParsedJdbcUrl parsed = JdbcUrlValidator.validate(userSuppliedUrl);

// 平台还会传 Properties 对象给驱动时
JdbcUrlValidator.validate(userSuppliedUrl, connectionProps);

// 最高保障：白名单模式，只允许超时/字符集/证书等已知良性参数
ValidationPolicy strict = ValidationPolicy.builder()
        .mode(ValidationPolicy.Mode.STRICT_ALLOWLIST)
        .build();
JdbcUrlValidator.validate(userSuppliedUrl, connectionProps, strict);

// 平台自定义追加黑名单/白名单
ValidationPolicy custom = ValidationPolicy.builder()
        .deny("sessionVariables")
        .allow("someVendorParam")
        .build();
```

校验失败抛出 `JdbcUrlSecurityException`，异常信息可安全展示给提交数据源的用户（只含参数名，不含内部状态）。校验通过后返回 `ParsedJdbcUrl`（驱动类型、主机列表、库名、属性列表），可用于审计日志。

## 集成建议

- 在**保存数据源**和**每次建连前**各校验一次（防止库中历史脏数据被直接建连）。
- 校验通过 ≠ 目标可信。建议同时配合：出网 egress 策略（平台服务器只能访问业务网段数据库端口）、各数据源独立的低权限数据库账号、驱动保持最新版本。
- 若平台面向的是强对抗场景，直接使用 `STRICT_ALLOWLIST` 模式。

## 构建与测试

无第三方依赖，JDK 11+ 即可：

```bash
javac -d out $(find src -name '*.java')
java -cp out com.platform.security.jdbc.ValidatorTestMain
```

测试覆盖：已知攻击 payload（MySQL 反序列化链、pg socketFactory RCE、H2 INIT）、解析差异绕过（大小写、%XX 编码、重复参数、address=() 语法、userinfo、控制字符）、正常业务参数（超时/字符集/证书/时区）、Properties 对象通道、严格白名单模式、结构边界（非法端口、超长 URL、null）。

## 已知边界

- 黑名单模式无法预见未来驱动版本新增的危险参数；新驱动版本上线前应复核其属性文档，必要时用 `ValidationPolicy.builder().deny(...)` 追加，或切换白名单模式。
- H2 的 `file:`/`zip:` 形态默认允许（部分平台确有嵌入式需求），但 `INIT` 在任何形态下都被拒绝。若平台不需要本地文件库，建议用 egress 或自定义策略进一步限制。
- 本模块只校验连接参数，不限制建连后执行的 SQL；SQL 层防护（只读账号、SQL 审计）需在平台其他层实现。
