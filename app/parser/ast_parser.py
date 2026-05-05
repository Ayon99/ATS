import ast
from typing import Optional


class ASTParser:
    """Parses Python code into AST for analysis"""
    
    @staticmethod
    def parse(code: str) -> Optional[ast.AST]:
        """
        Parse Python code into AST
        
        Args:
            code: Python source code string
            
        Returns:
            AST tree or None if parsing fails
        """
        try:
            return ast.parse(code)
        except SyntaxError as e:
            # Return None for invalid Python code
            # Scanner will handle this gracefully
            return None
    
    @staticmethod
    def get_source_segment(code: str, node: ast.AST) -> str:
        """
        Extract source code snippet for a given AST node
        
        Args:
            code: Original source code
            node: AST node
            
        Returns:
            Source code snippet
        """
        try:
            return ast.get_source_segment(code, node) or ""
        except:
            return ""
    
    @staticmethod
    def get_node_location(node: ast.AST) -> tuple[int, int]:
        """
        Get line and column number for AST node
        
        Args:
            node: AST node
            
        Returns:
            Tuple of (line, column)
        """
        return (
            getattr(node, 'lineno', 0),
            getattr(node, 'col_offset', 0)
        )