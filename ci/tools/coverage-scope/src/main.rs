// Copyright (C) 2027 Thijs Eilander
// SPDX-License-Identifier: BSD-2-Clause
use std::{env, fs, process};
use syn::{
    Attribute, Item, Stmt,
    spanned::Spanned,
    visit::{self, Visit},
};

fn test_only(attrs: &[Attribute]) -> bool {
    attrs.iter().any(|a| {
        a.path().is_ident("cfg")
            && a.parse_args::<syn::Ident>()
                .is_ok_and(|ident| ident == "test")
    })
}

fn mentions(tokens: proc_macro2::TokenStream, needle: &str) -> bool {
    tokens.into_iter().any(|token| match token {
        proc_macro2::TokenTree::Ident(name) => name == needle,
        proc_macro2::TokenTree::Group(group) => mentions(group.stream(), needle),
        _ => false,
    })
}

fn test_cfg_in_macro(tokens: proc_macro2::TokenStream) -> bool {
    use proc_macro2::{Delimiter, TokenTree};
    let tokens: Vec<_> = tokens.into_iter().collect();
    for window in tokens.windows(3) {
        if let [
            TokenTree::Ident(name),
            TokenTree::Punct(bang),
            TokenTree::Group(args),
        ] = window
            && name == "cfg"
            && bang.as_char() == '!'
            && mentions(args.stream(), "test")
        {
            return true;
        }
    }
    for window in tokens.windows(2) {
        if let [TokenTree::Punct(hash), TokenTree::Group(attr)] = window
            && hash.as_char() == '#'
            && attr.delimiter() == Delimiter::Bracket
            && let Ok(meta) = syn::parse2::<syn::Meta>(attr.stream())
            && (meta.path().is_ident("test")
                || matches!(meta, syn::Meta::List(ref list)
                    if (list.path.is_ident("cfg") || list.path.is_ident("cfg_attr"))
                        && mentions(list.tokens.clone(), "test")))
        {
            return true;
        }
    }
    tokens.into_iter().any(|token| match token {
        TokenTree::Group(group) => test_cfg_in_macro(group.stream()),
        _ => false,
    })
}

fn include_in_tokens(tokens: proc_macro2::TokenStream) -> bool {
    use proc_macro2::TokenTree;
    let tokens: Vec<_> = tokens.into_iter().collect();
    tokens.windows(3).any(|window| {
        matches!(window, [TokenTree::Ident(name), TokenTree::Punct(bang), TokenTree::Group(_)]
            if name == "include" && bang.as_char() == '!')
    }) || tokens.into_iter().any(|token| match token {
        TokenTree::Group(group) => include_in_tokens(group.stream()),
        _ => false,
    })
}

struct RejectDetached;
impl<'ast> Visit<'ast> for RejectDetached {
    fn visit_item_mod(&mut self, module: &'ast syn::ItemMod) {
        if module.content.is_none() {
            eprintln!(
                "unsupported out-of-line test module at line {}",
                module.span().start().line
            );
            process::exit(1);
        }
        visit::visit_item_mod(self, module);
    }
    fn visit_macro(&mut self, node: &'ast syn::Macro) {
        if node
            .path
            .segments
            .last()
            .is_some_and(|part| part.ident == "include")
            || include_in_tokens(node.tokens.clone())
        {
            eprintln!(
                "unsupported include! in test-only scope at line {}",
                node.span().start().line
            );
            process::exit(1);
        }
        visit::visit_macro(self, node);
    }
}

struct Scope;
impl Scope {
    fn range(&self, span: proc_macro2::Span, reason: &str) {
        let a = span.start();
        let b = span.end();
        println!(
            "{}\t{}\t{}\t{}\t{}",
            a.line, a.column, b.line, b.column, reason
        );
    }
}
impl<'ast> Visit<'ast> for Scope {
    fn visit_item(&mut self, item: &'ast Item) {
        let attrs = match item {
            Item::Const(v) => &v.attrs,
            Item::Fn(v) => &v.attrs,
            Item::Mod(v) => &v.attrs,
            Item::Impl(v) => &v.attrs,
            Item::Static(v) => &v.attrs,
            Item::Struct(v) => &v.attrs,
            Item::Enum(v) => &v.attrs,
            Item::Use(v) => &v.attrs,
            Item::Type(v) => &v.attrs,
            Item::Macro(v) => &v.attrs,
            Item::Trait(v) => &v.attrs,
            Item::Union(v) => &v.attrs,
            Item::ExternCrate(v) => &v.attrs,
            Item::ForeignMod(v) => &v.attrs,
            Item::TraitAlias(v) => &v.attrs,
            _ => {
                visit::visit_item(self, item);
                return;
            }
        };
        let test_function =
            matches!(item, Item::Fn(_)) && attrs.iter().any(|attr| attr.path().is_ident("test"));
        if test_only(attrs) || test_function {
            RejectDetached.visit_item(item);
            self.range(
                item.span(),
                if test_function { "test" } else { "cfg(test)" },
            );
        } else if matches!(item, Item::Const(_)) {
            self.range(item.span(), "const-item");
            visit::visit_item(self, item);
        } else {
            visit::visit_item(self, item);
        }
    }
    fn visit_impl_item_fn(&mut self, item: &'ast syn::ImplItemFn) {
        if test_only(&item.attrs) {
            RejectDetached.visit_impl_item_fn(item);
            self.range(item.span(), "cfg(test)");
        } else {
            visit::visit_impl_item_fn(self, item);
        }
    }
    fn visit_stmt(&mut self, stmt: &'ast Stmt) {
        let attrs = match stmt {
            Stmt::Local(v) => Some(&v.attrs),
            Stmt::Expr(syn::Expr::Block(v), _) => Some(&v.attrs),
            Stmt::Expr(syn::Expr::MethodCall(v), _) => Some(&v.attrs),
            Stmt::Expr(syn::Expr::Call(v), _) => Some(&v.attrs),
            Stmt::Expr(syn::Expr::Assign(v), _) => Some(&v.attrs),
            Stmt::Macro(v) => Some(&v.attrs),
            _ => None,
        };
        if attrs.is_some_and(|a| test_only(a)) {
            RejectDetached.visit_stmt(stmt);
            self.range(stmt.span(), "cfg(test)");
        } else {
            visit::visit_stmt(self, stmt);
        }
    }
    fn visit_field(&mut self, item: &'ast syn::Field) {
        if test_only(&item.attrs) {
            RejectDetached.visit_field(item);
            self.range(item.span(), "cfg(test)");
        } else {
            visit::visit_field(self, item);
        }
    }
    fn visit_field_value(&mut self, item: &'ast syn::FieldValue) {
        if test_only(&item.attrs) {
            RejectDetached.visit_field_value(item);
            self.range(item.span(), "cfg(test)");
        } else {
            visit::visit_field_value(self, item);
        }
    }
    fn visit_attribute(&mut self, attr: &'ast Attribute) {
        if attr.path().is_ident("cfg_attr")
            && let syn::Meta::List(list) = &attr.meta
            && mentions(list.tokens.clone(), "test")
        {
            eprintln!(
                "unsupported test cfg_attr at line {}",
                attr.span().start().line
            );
            process::exit(1);
        }
        if attr.path().is_ident("cfg")
            && let syn::Meta::List(list) = &attr.meta
        {
            let production_only = attr.parse_args::<syn::Meta>().is_ok_and(|meta| {
                    matches!(meta, syn::Meta::List(ref inner) if inner.path.is_ident("not")
                        && syn::parse2::<syn::Ident>(inner.tokens.clone()).is_ok_and(|id| id == "test"))
                });
            if mentions(list.tokens.clone(), "test") && !production_only {
                eprintln!(
                    "unsupported test cfg syntax at line {}",
                    attr.span().start().line
                );
                process::exit(1);
            }
        }
        visit::visit_attribute(self, attr);
    }
    fn visit_macro(&mut self, node: &'ast syn::Macro) {
        if include_in_tokens(node.tokens.clone()) {
            eprintln!(
                "unsupported include! in opaque macro at line {}",
                node.span().start().line
            );
            process::exit(1);
        }
        if (node.path.is_ident("cfg") && mentions(node.tokens.clone(), "test"))
            || test_cfg_in_macro(node.tokens.clone())
        {
            eprintln!(
                "unsupported test cfg in macro at line {}",
                node.span().start().line
            );
            process::exit(1);
        }
        visit::visit_macro(self, node);
    }
}
fn main() {
    let Some(path) = env::args_os().nth(1) else {
        eprintln!("missing source path");
        process::exit(2)
    };
    let result = fs::read_to_string(path)
        .map_err(|e| e.to_string())
        .and_then(|s| syn::parse_file(&s).map_err(|e| e.to_string()));
    match result {
        Ok(file) => Scope.visit_file(&file),
        Err(e) => {
            eprintln!("{e}");
            process::exit(1)
        }
    }
}
