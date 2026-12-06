# GitHub profile integration

A public GitHub repository can serve a static animated image through its raw content URL. The profile README must be in the public repository named exactly like the account. GitHub does not execute the source WebGL scene in the README.

After an authorized, signed product commit is pushed, substitute the actual account, repository and full commit SHA:

```markdown
[![VKRT Storm — Arte · Ciencia · Tiempo](https://raw.githubusercontent.com/ACCOUNT/REPOSITORY/FULL_COMMIT_SHA/assets/overview.webp)](https://github.com/ACCOUNT/REPOSITORY)

*Powered by VKRT HTML-to-Overview.* · [Static alternative](https://github.com/ACCOUNT/REPOSITORY/blob/FULL_COMMIT_SHA/assets/poster.png)
```

Before changing an existing profile, preserve its README and confirm that the raw URL serves the expected bytes and appropriate image media type. Check the actual rendered repository README and profile in a signed-out browser, desktop Firefox/Chromium and mobile, observing at least three repeats. Inspect that text remains readable and the gold effect is visible. Verify initial loading time, responsive width, and the loop transition. If an image proxy rewrites or freezes the image, do not claim success; use a qualified alternate format or the static poster until compatibility is resolved. A static alternative and notice about motion/flashing should remain available. No new hosting or Pages is needed.

GitHub documentation: https://docs.github.com/en/account-and-profile/how-tos/profile-customization/managing-your-profile-readme and https://docs.github.com/en/repositories/working-with-files/managing-large-files/about-large-files-on-github.
