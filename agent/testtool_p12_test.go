package agent

import (
	"context"
	"encoding/json"

	"github.com/Autumn-27/norma/permission"
	actool "github.com/Autumn-27/norma/tool"
)

// staticTestTool is a minimal CoreTool fixture for tool-list filtering tests.
func staticTestTool(name string) actool.CoreTool {
	return actool.Build(actool.Spec{
		Name: name, Description: "fixture " + name,
		Schema: map[string]any{"type": "object", "properties": map[string]any{}},
		Permissions: func(context.Context, json.RawMessage, permission.Context) permission.Decision {
			return permission.Allowed()
		},
		Run: func(context.Context, json.RawMessage, *actool.ToolContext) (actool.Result, error) {
			return actool.Text("ok"), nil
		},
	})
}
