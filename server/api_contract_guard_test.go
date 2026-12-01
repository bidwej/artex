package server

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"testing"
)

func TestHTTPResponsesDoNotUseRawAnyMaps(t *testing.T) {
	entries, err := os.ReadDir(".")
	if err != nil {
		t.Fatal(err)
	}
	fset := token.NewFileSet()
	for _, entry := range entries {
		if entry.IsDir() || filepath.Ext(entry.Name()) != ".go" || strings.HasSuffix(entry.Name(), "_test.go") {
			continue
		}
		file, err := parser.ParseFile(fset, entry.Name(), nil, 0)
		if err != nil {
			t.Fatalf("parse %s: %v", entry.Name(), err)
		}
		ast.Inspect(file, func(node ast.Node) bool {
			if spec, ok := node.(*ast.TypeSpec); ok {
				structure, ok := spec.Type.(*ast.StructType)
				if !ok {
					return true
				}
				for _, field := range structure.Fields.List {
					if field.Tag == nil || !hasJSONTag(field.Tag.Value) || !containsUntypedJSONValue(field.Type) {
						continue
					}
					t.Errorf("%s: JSON field on %s has an untyped value", fset.Position(field.Pos()), spec.Name.Name)
				}
				return true
			}
			call, ok := node.(*ast.CallExpr)
			if !ok || len(call.Args) != 3 {
				return true
			}
			name, ok := call.Fun.(*ast.Ident)
			if !ok || name.Name != "writeJSON" || !isRawAnyMap(call.Args[2]) {
				return true
			}
			t.Errorf("%s: HTTP response uses a raw map[string]any", fset.Position(call.Pos()))
			return true
		})
	}
}

func hasJSONTag(raw string) bool {
	tag, err := strconv.Unquote(raw)
	if err != nil {
		return false
	}
	_, ok := reflect.StructTag(tag).Lookup("json")
	return ok
}

func containsUntypedJSONValue(expr ast.Expr) bool {
	switch value := expr.(type) {
	case *ast.Ident:
		return value.Name == "any" || value.Name == "interface{}"
	case *ast.InterfaceType:
		return value.Methods == nil || len(value.Methods.List) == 0
	case *ast.ArrayType:
		return containsUntypedJSONValue(value.Elt)
	case *ast.MapType:
		return containsUntypedJSONValue(value.Key) || containsUntypedJSONValue(value.Value)
	case *ast.StarExpr:
		return containsUntypedJSONValue(value.X)
	case *ast.ParenExpr:
		return containsUntypedJSONValue(value.X)
	}
	return false
}

func isRawAnyMap(expr ast.Expr) bool {
	if paren, ok := expr.(*ast.ParenExpr); ok {
		return isRawAnyMap(paren.X)
	}
	literal, ok := expr.(*ast.CompositeLit)
	if !ok {
		return false
	}
	mapType, ok := literal.Type.(*ast.MapType)
	if !ok {
		return false
	}
	key, keyOK := mapType.Key.(*ast.Ident)
	value, valueOK := mapType.Value.(*ast.Ident)
	return keyOK && key.Name == "string" && valueOK && value.Name == "any"
}
