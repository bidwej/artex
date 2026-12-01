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
			if !ok {
				return true
			}
			if name, ok := call.Fun.(*ast.Ident); ok && name.Name == "writeJSON" && len(call.Args) == 3 && isUntypedJSONCollection(call.Args[2]) {
				t.Errorf("%s: HTTP response uses an untyped JSON collection", fset.Position(call.Pos()))
				return true
			}
			if isResponseEncoder(call) && len(call.Args) == 1 && isUntypedJSONCollection(call.Args[0]) {
				t.Errorf("%s: HTTP response encoder uses an untyped JSON collection", fset.Position(call.Pos()))
			}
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

func isUntypedJSONCollection(expr ast.Expr) bool {
	if paren, ok := expr.(*ast.ParenExpr); ok {
		return isUntypedJSONCollection(paren.X)
	}
	literal, ok := expr.(*ast.CompositeLit)
	if !ok {
		return false
	}
	switch collection := literal.Type.(type) {
	case *ast.MapType:
		key, keyOK := collection.Key.(*ast.Ident)
		return keyOK && key.Name == "string" && containsUntypedJSONValue(collection.Value)
	case *ast.ArrayType:
		return containsUntypedJSONValue(collection.Elt)
	default:
		return false
	}
}

func isResponseEncoder(call *ast.CallExpr) bool {
	selector, ok := call.Fun.(*ast.SelectorExpr)
	if !ok || selector.Sel.Name != "Encode" {
		return false
	}
	encoder, ok := selector.X.(*ast.CallExpr)
	if !ok {
		return false
	}
	constructor, ok := encoder.Fun.(*ast.SelectorExpr)
	if !ok || constructor.Sel.Name != "NewEncoder" || len(encoder.Args) != 1 {
		return false
	}
	_, isResponseWriter := encoder.Args[0].(*ast.Ident)
	return isResponseWriter
}
