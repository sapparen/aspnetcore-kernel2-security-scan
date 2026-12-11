# Anonymous reflected Razor unquoted-attribute gate

This experiment tests a stronger attack path for the existing Razor unquoted
attribute root cause. The attacker places the payload entirely in a query
parameter and needs no target-application account. A logged-in administrator
must open the crafted top-level URL.

The positive page uses the default Razor encoding pipeline with an unquoted
dynamic attribute. The payload splits into a real `onmouseover` attribute. The
administrator interaction is represented by hovering the document action after
opening the crafted URL. The matched control renders the identical value inside
a quoted attribute and must remain inert.

The runner validates two isolated application processes, distinct cookies and
secrets, anonymous direct-access controls, the quoted control, protected
administrator read/write impact, and reciprocal cross-instance cookie
rejection. It does not claim execution without administrator interaction or
platform-wide reach.
