// The object picker of the environment form: the search box offers the tables or collections the
// datasource listed, and each one picked becomes a chip with a hidden input the form submits.
(function () {
  function add(input) {
    var name = input.value.trim();
    var id = input.dataset.source;
    var list = document.getElementById("objs_" + id);
    var chips = document.getElementById("chips_" + id);
    input.value = "";
    if (!name) return;
    var known = Array.prototype.map.call(list.options, function (o) { return o.value; });
    if (known.length && known.indexOf(name) < 0) return;
    var taken = Array.prototype.some.call(chips.querySelectorAll("input"), function (i) {
      return i.value.toLowerCase() === name.toLowerCase();
    });
    if (taken) return;
    var chip = document.createElement("span");
    chip.className = "chip";
    var hidden = document.createElement("input");
    hidden.type = "hidden";
    hidden.name = "objects_" + id;
    hidden.value = name;
    var remove = document.createElement("button");
    remove.type = "button";
    remove.className = "remove";
    remove.title = "Remover";
    remove.textContent = "×";
    chip.append(hidden, document.createTextNode(name), remove);
    chips.append(chip);
  }

  document.addEventListener("change", function (e) {
    if (e.target.classList.contains("pick")) add(e.target);
  });
  document.addEventListener("keydown", function (e) {
    if (e.key === "Enter" && e.target.classList.contains("pick")) {
      e.preventDefault();
      add(e.target);
    }
  });
  document.addEventListener("click", function (e) {
    if (e.target.classList.contains("remove")) e.target.closest(".chip").remove();
  });
})();
