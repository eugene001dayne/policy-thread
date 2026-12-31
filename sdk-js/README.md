# policythread for JavaScript and TypeScript

Client for a [PolicyThread](https://github.com/eugene001dayne/policy-thread)
server running on your machine. Start it with `policythread serve`
(the server is the Python package: `pip install policythread`).

```js
const { PolicyThread } = require("policythread");

const answer = await new PolicyThread().check(userInput, aiOutput);
if (answer.action === "block") {
  // do not show aiOutput
}
```

Every failure throws `PolicyThreadError`. Treat that as a block.
