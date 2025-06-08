# psionic

To build and run the web application:

```sh
wasm-pack build --target=web psionic-wasm
miniserve psionic-wasm --index "index.html" -p 8080
```
