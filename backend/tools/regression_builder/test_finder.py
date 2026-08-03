import ast
from typing import Dict, Any

class RegressionBuilder:
    """
    Python Abstract Syntax Tree (AST) compiler. 
    Statically analyzes raw python source code to map out Pytest / Unittest 
    structures (Classes, stand-alone functions, and their docstrings) 
    without the massive security risk of executing raw user code.
    """
    
    @staticmethod
    def analyze_test_file(python_code: str, filename: str = "unknown_test.py") -> Dict[str, Any]:
        try:
            tree = ast.parse(python_code)
        except SyntaxError as e:
            return {"error": f"Compilation Syntax Error in {filename}: {str(e)}"}
            
        suites = []
        standalone_tests = []
        
        for node in ast.iter_child_nodes(tree):
            # Inspect Object Oriented Test Suites (Classes)
            if isinstance(node, ast.ClassDef):
                methods = []
                for child in node.body:
                    if isinstance(child, ast.FunctionDef) and child.name.startswith("test_"):
                        doc_node = ast.get_docstring(child)
                        methods.append({
                            "name": child.name,
                            "line_number": child.lineno,
                            "description": doc_node.strip() if doc_node else "Missing docstring definition."
                        })
                
                # Register class if it matches PyTest discovery definitions
                if node.name.startswith("Test") or len(methods) > 0:
                    suites.append({
                        "suite_name": node.name,
                        "line_number": node.lineno,
                        "tests": methods
                    })
                    
            # Inspect Procedural PyTest style (Standalone Functions)
            elif isinstance(node, ast.FunctionDef):
                if node.name.startswith("test_"):
                    doc_node = ast.get_docstring(node)
                    standalone_tests.append({
                        "name": node.name,
                        "line_number": node.lineno,
                        "description": doc_node.strip() if doc_node else "Missing docstring definition."
                    })
                    
        total_tests = sum(len(s["tests"]) for s in suites) + len(standalone_tests)
        
        return {
            "summary": {
                "file_analyzed": filename,
                "total_suites": len(suites),
                "total_tests_discovered": total_tests
            },
            "standalone": standalone_tests,
            "suites": suites
        }
