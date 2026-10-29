// Crucible-owned adapter. Links to an unmodified, separately downloaded CAT.
// Direct parameter entry avoids CAT's exploratory parameter enumerator, whose
// rate filter excludes valid short research instances. No attack is rewritten.
#include <iostream>
#include <sstream>
#include <stdexcept>
#include <algorithm>
#include "attack.h"
#include "problem.h"
#include "collision_prob.h"
#include "random.h"

static bigint number(const std::string &s) {
  if (s.empty() || s.size() > 200 || s.find_first_not_of("0123456789") != std::string::npos)
    throw std::runtime_error("nonnegative decimal integer required");
  return bigint(s);
}

int main(int argc, char **argv) {
  try {
    if (argc != 7 && argc != 8) throw std::runtime_error("usage: bridge predict|calibrate N K W isd0|isd1|isd2 Qcsv [trials]");
    std::string mode = argv[1], name = argv[5];
    if (mode != "predict" && mode != "calibrate") throw std::runtime_error("unknown mode");
    std::vector<bigint> P{number(argv[2]),number(argv[3]),number(argv[4])}, Q;
    if (P[0] < 4 || P[0] > 16384 || P[1] < 2 || P[1] >= P[0] || P[2] < 1 || P[2] >= P[0]-P[1])
      throw std::runtime_error("outside adapter problem domain");
    std::stringstream stream(argv[6]); std::string token;
    while (std::getline(stream,token,',')) Q.push_back(number(token));
    const attack *a = nullptr; const problem *e = nullptr;
    for (const auto &x: attack_list) if (name == x.name && (name == "isd0" || name == "isd1" || name == "isd2")) a = &x;
    for (const auto &x: problem_list) if (std::string(x.name) == "uniformmatrix") e = &x;
    if (!a || !e || Q.size() != a->paramnames.size() || !a->params_valid(P,Q)) throw std::runtime_error("invalid attack parameters");
    bigint cost = a->cost(P,Q);
    bigfloat prob = a->prob(P,Q);
    bigfloat inputs = e->numinputs(P), outputs = e->numoutputs(P);
    bigfloat prob2 = collision_lastmatch_prob(prob*inputs,inputs,outputs);
    std::cout << "predictedcp problem=uniformmatrix N=" << P[0] << ",K=" << P[1] << ",W=" << P[2] << " attack=" << name << ' ';
    for (size_t i=0;i<Q.size();++i) std::cout << (i ? "," : "") << a->paramnames[i] << '=' << Q[i];
    std::cout << " lgratio " << log2(bigfloat(cost))-log2(prob)
      << " lgratio2 " << log2(bigfloat(cost))-log2(prob2)
      << " cost " << cost << " lgcost " << log2(bigfloat(cost))
      << " prob " << prob << " lgprob " << log2(prob)
      << " prob2 " << prob2 << " lgprob2 " << log2(prob2) << '\n' << std::flush;
    if (mode == "predict") { if (argc != 7) throw std::runtime_error("unexpected trials"); return 0; }
    if (argc != 8 || P[0] > 128 || cost > 1000000) throw std::runtime_error("calibration cap exceeded");
    bigint bt = number(argv[7]);
    if (bt < 64 || bt > 4096 || bt%64 != 0) throw std::runtime_error("trials must be a multiple of 64 in [64,4096]");
    int trials = std::stoi(argv[7]), successes = 0;
    bigint actual = 0;
    for (int base=0;base<trials;base+=64) {
      std::vector<std::pair<std::vector<bool>,std::vector<bool>>> instances;
      for (int t=0;t<64;++t) { random_seed(base+t); instances.push_back(e->psgen(P)); }
      std::vector<bit> pub;
      for (size_t j=0;j<instances[0].first.size();++j) {
        std::bitset<64> bits;
        for (int t=0;t<64;++t) bits[t]=instances[t].first[j];
        pub.push_back(bit(bits));
      }
      random_seed(); bit::clear_all();
      auto answer = a->circuit(pub,P,Q);
      actual = bit::ops();
      if (actual != cost) throw std::runtime_error("predicted and simulated gate counts differ");
      if (answer.size() != instances[0].second.size()) throw std::runtime_error("output size mismatch");
      for (int t=0;t<64;++t) {
        bool ok=true;
        for (size_t j=0;j<answer.size();++j) if (answer[j].value_vector()[t] != instances[t].second[j]) ok=false;
        successes+=ok;
      }
    }
    std::cout << "calibration trials=" << trials << " successes=" << successes << " gates=" << actual << " problem_seeds=0.." << trials-1 << " attack_seed=default\n";
    return 0;
  } catch (const std::exception &e) { std::cerr << e.what() << '\n'; return 2; }
}
