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
	responseWriterHelperEncodes := map[token.Pos]bool{}
	for _, entry := range entries {
		if entry.IsDir() || filepath.Ext(entry.Name()) != ".go" || strings.HasSuffix(entry.Name(), "_test.go") {
			continue
		}
		file, err := parser.ParseFile(fset, entry.Name(), nil, 0)
		if err != nil {
			t.Fatalf("parse %s: %v", entry.Name(), err)
		}
		for _, declaration := range file.Decls {
			function, ok := declaration.(*ast.FuncDecl)
			if !ok || function.Name.Name != "writeJSON" || function.Body == nil {
				continue
			}
			ast.Inspect(function.Body, func(node ast.Node) bool {
				call, ok := node.(*ast.CallExpr)
				if ok && isResponseEncoder(call) {
					responseWriterHelperEncodes[call.Pos()] = true
				}
				return true
			})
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
			if isResponseEncoder(call) && !responseWriterHelperEncodes[call.Pos()] && len(call.Args) == 1 && isUntypedJSONCollection(call.Args[0]) {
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
	return isUntypedJSONExpression(expr, map[any]bool{})
}

func isUntypedJSONExpression(expr ast.Expr, seen map[any]bool) bool {
	if paren, ok := expr.(*ast.ParenExpr); ok {
		return isUntypedJSONExpression(paren.X, seen)
	}
	switch value := expr.(type) {
	case *ast.CompositeLit:
		return isUntypedJSONType(value.Type, seen)
	case *ast.Ident:
		return isUntypedJSONObject(value.Obj, value, seen)
	default:
		return false
	}

}

func isUntypedJSONType(expr ast.Expr, seen map[any]bool) bool {
	switch collection := expr.(type) {
	case *ast.MapType:
		key, keyOK := collection.Key.(*ast.Ident)
		return keyOK && key.Name == "string" && isUntypedJSONValueType(collection.Value, seen)
	case *ast.ArrayType:
		return isUntypedJSONValueType(collection.Elt, seen)
	case *ast.Ident:
		return collection.Name == "any" || isUntypedJSONObject(collection.Obj, collection, seen)
	case *ast.StarExpr:
		return isUntypedJSONType(collection.X, seen)
	case *ast.ParenExpr:
		return isUntypedJSONType(collection.X, seen)
	default:
		return false
	}
}

func isUntypedJSONValueType(expr ast.Expr, seen map[any]bool) bool {
	switch value := expr.(type) {
	case *ast.Ident:
		return value.Name == "any" || value.Name == "interface{}" || isUntypedJSONObject(value.Obj, value, seen)
	case *ast.InterfaceType:
		return value.Methods == nil || len(value.Methods.List) == 0
	case *ast.ArrayType:
		return isUntypedJSONValueType(value.Elt, seen)
	case *ast.MapType:
		return isUntypedJSONValueType(value.Key, seen) || isUntypedJSONValueType(value.Value, seen)
	case *ast.StarExpr:
		return isUntypedJSONValueType(value.X, seen)
	case *ast.ParenExpr:
		return isUntypedJSONValueType(value.X, seen)
	default:
		return false
	}
}

func isUntypedJSONObject(object *ast.Object, identifier *ast.Ident, seen map[any]bool) bool {
	if object == nil || seen[object.Decl] {
		return false
	}
	seen[object.Decl] = true
	switch declaration := object.Decl.(type) {
	case *ast.TypeSpec:
		return isUntypedJSONType(declaration.Type, seen)
	case *ast.ValueSpec:
		if declaration.Type != nil {
			return isUntypedJSONType(declaration.Type, seen)
		}
		for i, name := range declaration.Names {
			if name == identifier && i < len(declaration.Values) {
				return isUntypedJSONExpression(declaration.Values[i], seen)
			}
		}
	case *ast.Field:
		return isUntypedJSONType(declaration.Type, seen)
	case *ast.AssignStmt:
		for i, target := range declaration.Lhs {
			if name, ok := target.(*ast.Ident); ok && name == identifier && i < len(declaration.Rhs) {
				return isUntypedJSONExpression(declaration.Rhs[i], seen)
			}
		}
	}
	return false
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
