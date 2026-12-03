document.addEventListener("DOMContentLoaded", function () {
    // 1. Collapsible Sidebar Persistence & Mobile Drawer Toggle
    const sidebarToggle = document.getElementById("sidebarToggle");
    const sidebarBackdrop = document.getElementById("sidebarBackdrop");
    const STORAGE_KEY = "parcelmatch_sidebar_collapsed";

    if (window.innerWidth >= 992 && localStorage.getItem(STORAGE_KEY) === "true") {
        document.body.classList.add("sidebar-collapsed");
    }

    if (sidebarToggle) {
        sidebarToggle.addEventListener("click", function () {
            if (window.innerWidth < 992) {
                document.body.classList.toggle("sidebar-mobile-open");
            } else {
                document.body.classList.toggle("sidebar-collapsed");
                const collapsed = document.body.classList.contains("sidebar-collapsed");
                localStorage.setItem(STORAGE_KEY, collapsed ? "true" : "false");
            }
        });
    }

    if (sidebarBackdrop) {
        sidebarBackdrop.addEventListener("click", function () {
            document.body.classList.remove("sidebar-mobile-open");
        });
    }

    // 2. Bootstrap 5 Client-Side Validation
    const forms = document.querySelectorAll(".needs-validation");
    Array.from(forms).forEach(function (form) {
        form.addEventListener(
            "submit",
            function (event) {
                if (!form.checkValidity()) {
                    event.preventDefault();
                    event.stopPropagation();
                }
                form.classList.add("was-validated");
            },
            false
        );
    });

    // 3. Copy Tracking ID Buttons
    document.querySelectorAll("[data-copy-tracking]").forEach(function (btn) {
        btn.addEventListener("click", function () {
            const value = btn.getAttribute("data-copy-tracking");
            if (!value) return;

            const showCopied = function () {
                const original = btn.innerHTML;
                btn.innerHTML = '<i class="bi bi-check2"></i> Copied';
                btn.classList.add("text-success");
                setTimeout(function () {
                    btn.innerHTML = original;
                    btn.classList.remove("text-success");
                }, 1800);
            };

            if (navigator.clipboard && navigator.clipboard.writeText) {
                navigator.clipboard.writeText(value).then(showCopied).catch(function () {
                    fallbackCopyText(value);
                    showCopied();
                });
            } else {
                fallbackCopyText(value);
                showCopied();
            }
        });
    });

    function fallbackCopyText(text) {
        const temp = document.createElement("textarea");
        temp.value = text;
        temp.style.position = "fixed";
        temp.style.opacity = "0";
        document.body.appendChild(temp);
        temp.select();
        try {
            document.execCommand("copy");
        } catch (err) {
            // Ignore fallback error
        }
        document.body.removeChild(temp);
    }

    // 4. Vehicle Capacity Validation Helper
    const maxCapInput = document.getElementById("max_capacity");
    const availCapInput = document.getElementById("available_capacity");
    if (maxCapInput && availCapInput) {
        const syncCapacityBounds = function () {
            const maxVal = parseFloat(maxCapInput.value);
            if (!isNaN(maxVal) && maxVal > 0) {
                availCapInput.max = maxVal;
                if (parseFloat(availCapInput.value) > maxVal) {
                    availCapInput.setCustomValidity("Available capacity cannot exceed maximum capacity.");
                } else {
                    availCapInput.setCustomValidity("");
                }
            } else {
                availCapInput.setCustomValidity("");
            }
        };
        maxCapInput.addEventListener("input", syncCapacityBounds);
        availCapInput.addEventListener("input", syncCapacityBounds);
    }

    // 5. Role-specific fields toggle on Registration page
    const roleSelect = document.getElementById("registerRoleSelect");
    if (roleSelect) {
        const shopFields = document.getElementById("shopkeeperFields");
        const opFields = document.getElementById("operatorFields");
        const toggleRoleFields = function () {
            const isShop = roleSelect.value === "shopkeeper";
            if (shopFields) {
                shopFields.classList.toggle("d-none", !isShop);
                shopFields.querySelectorAll("[data-role-required]").forEach(function (el) {
                    el.required = isShop;
                });
            }
            if (opFields) {
                opFields.classList.toggle("d-none", isShop);
                opFields.querySelectorAll("[data-role-required]").forEach(function (el) {
                    el.required = !isShop;
                });
            }
        };
        roleSelect.addEventListener("change", toggleRoleFields);
        toggleRoleFields();
    }

    // 6. Demo credential quick-fill buttons on Login page
    document.querySelectorAll("[data-demo-email]").forEach(function (btn) {
        btn.addEventListener("click", function () {
            const emailInput = document.getElementById("loginEmail");
            const passInput = document.getElementById("loginPassword");
            const roleInput = document.getElementById("portalRoleInput");
            const demoEmail = btn.getAttribute("data-demo-email");
            const demoPass = btn.getAttribute("data-demo-password");
            const demoRole = btn.getAttribute("data-demo-role");

            if (emailInput) emailInput.value = demoEmail;
            if (passInput) passInput.value = demoPass;
            if (roleInput && demoRole) roleInput.value = demoRole;

            document.querySelectorAll("[data-role-tab]").forEach(function (tab) {
                tab.classList.toggle("active", tab.getAttribute("data-role-tab") === demoRole);
            });
        });
    });

    // 7. Role tab selection on Login page
    document.querySelectorAll("[data-role-tab]").forEach(function (tab) {
        tab.addEventListener("click", function () {
            const roleVal = tab.getAttribute("data-role-tab");
            const roleInput = document.getElementById("portalRoleInput");
            if (roleInput) roleInput.value = roleVal;
            document.querySelectorAll("[data-role-tab]").forEach(function (t) {
                t.classList.toggle("active", t === tab);
            });
        });
    });
});
