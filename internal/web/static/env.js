// The object picker of the environment form. The checkboxes are the form fields; this script only
// filters the list, keeps the counter and the chips of picked objects, and runs the bulk buttons.
(function () {
  function setup(picker) {
    var query = picker.querySelector(".pq");
    var list = picker.querySelector(".plist");
    var count = picker.querySelector(".pcount");
    var empty = picker.querySelector(".pempty");
    var chips = picker.querySelector(".chips");
    var n = picker.querySelector(".pn");
    var none = picker.querySelector(".pnone");
    var total = Number(picker.dataset.total) || 0;
    var noun = picker.dataset.noun;

    function rows() { return Array.prototype.slice.call(list.querySelectorAll(".prow")); }
    function boxOf(row) { return row.querySelector("input"); }

    function update() {
      var q = query.value.trim().toLowerCase();
      var shown = 0, picked = [];
      rows().forEach(function (row) {
        var name = boxOf(row).value;
        var hit = name.toLowerCase().indexOf(q) >= 0;
        row.hidden = !hit;
        if (hit) shown++;
        if (boxOf(row).checked) picked.push(boxOf(row));
      });
      var all = total || rows().length;
      count.textContent = q ? shown + " de " + all : picked.length + " / " + all + " liberadas";
      empty.hidden = shown > 0 || !q;
      empty.querySelector("span").textContent = query.value.trim();
      n.textContent = picked.length;
      none.hidden = picked.length > 0;
      chips.replaceChildren.apply(chips, picked.map(function (box) {
        var chip = document.createElement("span");
        chip.className = "chip";
        var remove = document.createElement("button");
        remove.type = "button";
        remove.textContent = "×";
        remove.setAttribute("aria-label", "Remover " + box.value);
        remove.addEventListener("click", function () { box.checked = false; update(); });
        chip.append(document.createTextNode(box.value), remove);
        return chip;
      }));
    }

    query.addEventListener("input", update);
    list.addEventListener("change", update);
    picker.querySelector(".psel").addEventListener("click", function () {
      rows().forEach(function (row) { if (!row.hidden) boxOf(row).checked = true; });
      update();
    });
    picker.querySelector(".pclear").addEventListener("click", function () {
      rows().forEach(function (row) { boxOf(row).checked = false; });
      update();
    });
    var add = picker.querySelector(".pnew");
    if (add) {
      add.addEventListener("keydown", function (e) {
        if (e.key !== "Enter") return;
        e.preventDefault();
        var name = add.value.trim();
        add.value = "";
        if (!name) return;
        var existing = rows().filter(function (row) { return boxOf(row).value.toLowerCase() === name.toLowerCase(); })[0];
        if (existing) { boxOf(existing).checked = true; update(); return; }
        var row = document.createElement("label");
        row.className = "prow";
        var box = document.createElement("input");
        box.className = "chk";
        box.type = "checkbox";
        box.name = "objects_" + add.dataset.source;
        box.value = name;
        box.checked = true;
        var label = document.createElement("span");
        label.className = "pname";
        label.textContent = name;
        var tag = document.createElement("span");
        tag.className = "tag";
        tag.textContent = "liberada";
        row.append(box, label, tag);
        list.insertBefore(row, empty);
        update();
      });
    }
    update();
  }

  document.querySelectorAll(".picker").forEach(setup);
})();
