# Agent Note: 设置脱敏要么自证安全，要么拒绝协议读取

Status: implemented

English | [中文](2026-08-29-settings-redaction-fail-closed.md)

## 问题

`redactSecrets` 只遍历 `object`、`dict` 与 `array` 容器，因此只能经由 union 分支、intersection 成员、tuple 元素、transform、lazy 引用或 `dict` 键 schema 抵达的 `role('secret')` 字段会原样进入脱敏后的描述符，且 `secrets` 列表为空——协议面报告成功，机密却在泄漏。没有任何机制拒绝这类 schema；包 README 只能告诫作者绝不要这样建模机密，config-plane 备注则把答案暂缓给一个假想中 fail-closed 的 `describeForWire()`。

## 决策

`describe` 在 `redactSecrets` 下现在会先证明每个 namespace 的 schema，然后再脱敏。`unprovenSecretPaths` 沿 schema 自身的关系（`dict` 属性、`list` 分支、`inner` 元素）遍历，返回只能经由值遍历器不跟随的容器抵达的机密位置路径，并以 `*` 标记其键或下标只存在于值上的位置；列表非空时 `assertRedactionProvable` 抛错，报出 namespace 与违规路径。vendored schemastery 词表之外的类型会被拒绝而非猜测，因为其子节点无法枚举。不含机密的组合类型仍然合法，因此现有使用 union 或 transform 但没有 secret-role 字段的 namespace 不受影响；唯一声明机密的现存 schema（`web-search-deepseek`）把机密声明在普通对象属性上，照常描述。不带 `redactSecrets` 的所有者读取照旧返回原值。

闸门放在 `describe` 本身，而不是单独的 `describeForWire()` 入口：每条协议面本就被要求传 `redactSecrets: true`，在那里拒绝即可覆盖全部协议面，无需再造一个可能被绕开的新方法，也就不存在忘记换用新入口而继续服务不可证明 schema 的可能。

## 考虑过的替代方案

**在 `register()` 拒绝。** 不予采纳，因为注册时不知道 namespace 是否暴露于协议；非协议 namespace 完全可能合法地把机密放在 union 之后，在那里拒绝会过度拒绝。

**在值遍历遇到未遍历容器时丢弃整个值。** 不予采纳，因为它会在读取时静默丢弃良性的 union 数据，而且对无法枚举子节点的类型仍然无话可说。

**让遍历器学会遍历 union 与 transform。** 不予采纳，因为一个值只匹配 union 的一个分支，而 schema 声明了全部分支，遍历会虚构出值中并不存在的机密位置，并会在 transform 所属代码之外重新推导其输出。

## 后果

协议读取要么自证脱敏，要么带着 namespace 与路径大声失败；静默泄漏这一类缺口被关闭。其余脱敏缺口不变，仍记录在包 README 中：序列化的 schema 封装携带 secret 字段的 `.default(...)`，协议拒绝消息也可能引用 schema 文本。schemastery 新增类型时，必须在同一变更中扩展证明的类型词表。
