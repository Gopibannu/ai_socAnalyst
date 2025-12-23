async function login() {
  const res = await fetch("/login", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      username: u.value,
      password: p.value
    })
  });

  
    localStorage.setItem("auth", "1");
    location.href = "/";
    alert("Login failed");
}
