package server

// errCatalogPtBR maps the English translation of common/relevant backend error
// messages to Brazilian Portuguese. trMsg resolves pt-BR by first checking the
// dedicated catalog, then falling back to the English translation (never
// leaking Korean/Chinese), and finally to the source key.
var errCatalogPtBR = map[string]string{
	"Authentication is required":                 "É necessário autenticar",
	"The token is invalid or has expired":        "O token é inválido ou expirou",
	"A password has already been set":            "Uma senha já foi definida",
	"Enter a password":                           "Informe a senha",
	"The password must be at least 8 characters": "A senha deve ter pelo menos 8 caracteres",
	"The password must not exceed 72 bytes":      "A senha não pode ultrapassar 72 bytes",
	"Enter a new password":                       "Informe a nova senha",
	"Failed to encrypt the password":             "Falha ao criptografar a senha",
	"Failed to save: ":                           "Falha ao salvar: ",
	"Failed to generate a token":                 "Falha ao gerar o token",
	"The request format is invalid":              "O formato da requisição é inválido",
	"The current password is incorrect":          "A senha atual está incorreta",
	"Incorrect username or password":             "Usuário ou senha incorretos",
	"The setup token is incorrect. Enter the setup token printed on the [auth] line of the server console log": "O token de configuração está incorreto. Informe o token exibido na linha [auth] do log do servidor",
	"Too many failed attempts. Try again later":                                                                "Muitas tentativas falharam. Tente novamente mais tarde",
	"No API Key was provided":                                    "Nenhuma API Key foi informada",
	"LLM configuration #%d not found, or its API Key is not set": "Configuração de LLM #%d não encontrada ou API Key não definida",
	"The LLM configuration id is invalid or duplicated":          "O id da configuração de LLM é inválido ou duplicado",
	"Cannot start a conversation because the LLM is not ready: in System → LLM Settings, make sure there is an available and enabled configuration": "Não é possível iniciar a conversa porque o LLM não está pronto: em Sistema → Configurações de LLM, verifique se há uma configuração disponível e habilitada",
	"MCP not found":                                                  "MCP não encontrado",
	"Worker is not ready yet":                                        "O Worker ainda não está pronto",
	"asset_id is required":                                           "asset_id é obrigatório",
	"binding_ids is required":                                        "binding_ids é obrigatório",
	"The key value must be one of allow, ask, or deny":               "O valor de key deve ser allow, ask ou deny",
	"The kind value must be one of command, script, http, or shell":  "O valor de kind deve ser command, script, http ou shell",
	"targets cannot be empty":                                        "targets não pode ficar vazio",
	"The task_ids value cannot be empty":                             "O valor de task_ids não pode ficar vazio",
	"The scope value must be one of task, session, or staging":       "O valor de scope deve ser task, session ou staging",
	"Tool not found: ":                                               "Ferramenta não encontrada: ",
	"A message cannot exceed 4000 characters":                        "Uma mensagem não pode exceder 4000 caracteres",
	"The message cannot be empty":                                    "A mensagem não pode ficar vazia",
	"Built-in agents cannot be deleted":                              "Agentes integrados não podem ser excluídos",
	"Built-in agents cannot have their name or description modified": "Agentes integrados não têm nome ou descrição editáveis",
	"Goal not found":                                                 "Objetivo não encontrado",
	"The goal content cannot be empty":                               "O conteúdo do objetivo não pode ficar vazio",
	"Not a built-in tool, or it does not exist: ":                    "Não é uma ferramenta integrada ou não existe: ",
	"The path does not exist":                                        "O caminho não existe",
	"Not a directory":                                                "Não é um diretório",
	"The target path is a directory":                                 "O caminho de destino é um diretório",
	"The target directory does not exist":                            "O diretório de destino não existe",
	"The file does not exist":                                        "O arquivo não existe",
	"The data source is temporarily unavailable. Try again shortly":  "A fonte de dados está temporariamente indisponível. Tente novamente em instantes",
	"Failed to parse the app response: ":                             "Falha ao interpretar a resposta do app: ",
	"Failed to parse the service response: ":                         "Falha ao interpretar a resposta do service: ",
	"The path does not exist.":                                       "O caminho não existe.",
	"report_final":                                                   "report_final",
	"finding not found":                                              "Vulnerabilidade não encontrada",
	"submission not found":                                           "Submissão não encontrada",
	"program not found":                                              "Programa não encontrado",
	"campaign not found":                                             "Campanha não encontrada",
	"task not found":                                                 "Tarefa não encontrada",
	"template not found":                                             "Template não encontrado",
	"bundle not found":                                               "Bundle não encontrado",
	"attachment not found":                                           "Anexo não encontrado",
	"finding verification is disabled":                               "A verificação independente de vulnerabilidades está desabilitada",
	"finding must be independently verified before submission-ready": "A vulnerabilidade precisa ser verificada de forma independente antes de ficar pronta para submissão",
	"finding must be independently verified before submission":       "A vulnerabilidade precisa ser verificada de forma independente antes da submissão",
	"redaction review confirmation required":                         "É obrigatório confirmar a revisão de redação antes de exportar",
	"invalid report platform":                                        "Plataforma de relatório inválida",
	"invalid report template":                                        "Template de relatório inválido",
	"report template is too large":                                   "O template de relatório é muito grande",
	"report template has an unknown placeholder":                     "O template de relatório contém placeholder desconhecido",
	"video_url must be an http(s) URL":                               "video_url deve ser uma URL http(s)",
	"attachment is too large":                                        "O anexo é muito grande",
	"attachment type is not allowed":                                 "O tipo de anexo não é permitido",
	"attachment total size limit exceeded":                           "Limite total de anexos excedido",
	"invalid attachment filename":                                    "Nome de arquivo do anexo inválido",
	"invalid request body":                                           "Corpo da requisição inválido",
	"request body too large":                                         "Corpo da requisição muito grande",
	"campaign feature is disabled":                                   "O recurso de campanha está desabilitado",
	"authentication is required":                                     "É necessário autenticar",
	"too many requests":                                              "Muitas requisições",
}

// errCatalogExtra holds server-side messages introduced in P5 (and the updated
// language validation message) with translations for every supported language.
// Keys are stable English source strings except the language-validation key,
// which is Korean because existing tests pin it.
var errCatalogExtra = map[string]map[string]string{
	"지원하지 않는 언어입니다(en·ko·zh·es·ja·pt-BR 중 하나여야 합니다)": {
		"en":    "Unsupported language (supported: en, ko, zh, es, ja, pt-BR)",
		"ko":    "지원하지 않는 언어입니다(en·ko·zh·es·ja·pt-BR 중 하나여야 합니다)",
		"zh":    "不支持的语言（必须为 en、ko、zh、es、ja、pt-BR 之一）",
		"es":    "Idioma no admitido (debe ser en, ko, zh, es, ja o pt-BR)",
		"ja":    "サポートされていない言語です(en・ko・zh・es・ja・pt-BR のいずれかにしてください)",
		"pt-BR": "Idioma não suportado (deve ser en, ko, zh, es, ja ou pt-BR)",
	},
	"finding must be independently verified before submission": {
		"en":    "finding must be independently verified before submission",
		"zh":    "提交前必须先独立验证该漏洞",
		"es":    "la vulnerabilidad debe verificarse de forma independiente antes de enviarla",
		"ja":    "提出前に脆弱性を独立して検証する必要があります",
		"pt-BR": "a vulnerabilidade precisa ser verificada de forma independente antes da submissão",
	},
	"finding must be independently verified before submission-ready": {
		"en":    "finding must be independently verified before submission-ready",
		"zh":    "要进入可提交状态，必须先独立验证该漏洞",
		"es":    "la vulnerabilidad debe verificarse de forma independiente antes de quedar lista para envío",
		"ja":    "提出可能な状態にするには、脆弱性を独立して検証する必要があります",
		"pt-BR": "a vulnerabilidade precisa ser verificada de forma independente antes de ficar pronta para submissão",
	},
	"finding not found": {
		"en": "finding not found", "zh": "找不到漏洞",
		"es": "vulnerabilidad no encontrada", "ja": "脆弱性が見つかりません", "pt-BR": "vulnerabilidade não encontrada",
	},
	"submission not found": {
		"en": "submission not found", "zh": "找不到提交记录",
		"es": "submisión no encontrada", "ja": "提出記録が見つかりません", "pt-BR": "submissão não encontrada",
	},
	"redaction review confirmation required": {
		"en":    "redaction review confirmation required",
		"zh":    "导出前必须确认已审查敏感信息脱敏结果",
		"es":    "es obligatorio confirmar la revisión de redacción antes de exportar",
		"ja":    "エクスポート前にマスキング確認を承認する必要があります",
		"pt-BR": "É obrigatório confirmar a revisão de redação antes de exportar",
	},
	"invalid report platform": {
		"en": "invalid report platform", "zh": "无效的报告平台",
		"es": "plataforma de informe no válida", "ja": "無効なレポートプラットフォームです", "pt-BR": "Plataforma de relatório inválida",
	},
	"report template is too large": {
		"en": "report template is too large", "zh": "报告模板过大",
		"es": "la plantilla del informe es demasiado grande", "ja": "レポートテンプレートが大きすぎます", "pt-BR": "O template de relatório é muito grande",
	},
	"report template has an unknown placeholder": {
		"en": "report template has an unknown placeholder", "zh": "报告模板包含未知占位符", "es": "la plantilla del informe tiene un marcador desconocido",
		"ja": "レポートテンプレートに不明なプレースホルダーがあります", "pt-BR": "O template de relatório contém um placeholder desconhecido",
	},
	"video_url must be an http(s) URL": {
		"en": "video_url must be an http(s) URL", "zh": "video_url 必须是 http(s) URL", "es": "video_url debe ser una URL http(s)",
		"ja": "video_url は http(s) URL である必要があります", "pt-BR": "video_url deve ser uma URL http(s)",
	},
	"invalid report template": {
		"en": "invalid report template", "zh": "无效的报告模板",
		"es": "plantilla de informe no válida", "ja": "無効なレポートテンプレートです", "pt-BR": "Template de relatório inválido",
	},
	"attachment is too large": {
		"en": "attachment is too large", "zh": "附件过大",
		"es": "el archivo adjunto es demasiado grande", "ja": "添付ファイルが大きすぎます", "pt-BR": "O anexo é muito grande",
	},
	"attachment type is not allowed": {
		"en": "attachment type is not allowed", "zh": "不允许的附件类型",
		"es": "tipo de archivo adjunto no permitido", "ja": "許可されていない添付ファイル形式です", "pt-BR": "O tipo de anexo não é permitido",
	},
	"attachment total size limit exceeded": {
		"en": "attachment total size limit exceeded", "zh": "附件总大小超出限制",
		"es": "se superó el límite total de tamaño de adjuntos", "ja": "添付ファイルの合計サイズ上限を超えました", "pt-BR": "Limite total de anexos excedido",
	},
	"invalid attachment filename": {
		"en": "invalid attachment filename", "zh": "无效的附件文件名",
		"es": "nombre de archivo adjunto no válido", "ja": "無効な添付ファイル名です", "pt-BR": "Nome de arquivo do anexo inválido",
	},
	"invalid request body": {
		"en": "invalid request body", "zh": "无效的请求体",
		"es": "cuerpo de solicitud no válido", "ja": "無効なリクエスト本文です", "pt-BR": "Corpo da requisição inválido",
	},
	"request body too large": {
		"en": "request body too large", "zh": "请求体过大",
		"es": "cuerpo de solicitud demasiado grande", "ja": "リクエスト本文が大きすぎます", "pt-BR": "Corpo da requisição muito grande",
	},
	"campaign feature is disabled": {
		"en": "campaign feature is disabled", "zh": "活动功能已禁用",
		"es": "la función de campaña está deshabilitada", "ja": "キャンペーン機能は無効です", "pt-BR": "O recurso de campanha está desabilitado",
	},
	"invalid report template placeholder": {
		"en": "invalid report template placeholder", "zh": "无效的报告模板占位符",
		"es": "marcador de plantilla de informe no válido", "ja": "無効なレポートテンプレートのプレースホルダーです", "pt-BR": "Placeholder do template de relatório inválido",
	},
	"report platform is required": {
		"en": "report platform is required", "zh": "报告平台为必填项",
		"es": "la plataforma del informe es obligatoria", "ja": "レポートプラットフォームは必須です", "pt-BR": "A plataforma do relatório é obrigatória",
	},
	"template body is required": {
		"en": "template body is required", "zh": "模板正文为必填项",
		"es": "el cuerpo de la plantilla es obligatorio", "ja": "テンプレート本文は必須です", "pt-BR": "O corpo do template é obrigatório",
	},
	"bundle not found": {
		"en": "bundle not found", "zh": "找不到证据包",
		"es": "paquete no encontrado", "ja": "証拠バンドルが見つかりません", "pt-BR": "Bundle não encontrado",
	},
	"attachment not found": {
		"en": "attachment not found", "zh": "找不到附件",
		"es": "archivo adjunto no encontrado", "ja": "添付ファイルが見つかりません", "pt-BR": "Anexo não encontrado",
	},
	"campaign not found": {
		"en": "campaign not found", "zh": "找不到活动",
		"es": "campaña no encontrada", "ja": "キャンペーンが見つかりません", "pt-BR": "Campanha não encontrada",
	},
	"task not found": {
		"en": "task not found", "zh": "找不到任务",
		"es": "tarea no encontrada", "ja": "タスクが見つかりません", "pt-BR": "Tarefa não encontrada",
	},
	"report template not found": {
		"en": "report template not found", "zh": "找不到报告模板",
		"es": "plantilla de informe no encontrada", "ja": "レポートテンプレートが見つかりません", "pt-BR": "Template de relatório não encontrado",
	},
	"finding is not linked to a program": {
		"en": "finding is not linked to a program", "zh": "漏洞未关联到项目",
		"es": "la vulnerabilidad no está vinculada a un programa", "ja": "脆弱性がプログラムにリンクされていません", "pt-BR": "A vulnerabilidade não está vinculada a um programa",
	},
	"invalid attachment type or filename": {
		"en": "invalid attachment type or filename", "zh": "无效的附件类型或文件名",
		"es": "tipo o nombre de archivo adjunto no válido", "ja": "無効な添付ファイルの種類または名前です", "pt-BR": "Tipo ou nome de arquivo do anexo inválido",
	},
	"invalid bundle version": {
		"en": "invalid bundle version", "zh": "无效的包版本",
		"es": "versión de paquete no válida", "ja": "無効なバンドルバージョンです", "pt-BR": "Versão de bundle inválida",
	},
}
